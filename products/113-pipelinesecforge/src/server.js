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
  canAccessTsaRegion,
} = require('./security');
const {
  validatePhmsaOpid,
  validateApi1164ZoneId,
  classifyPipelineCorridorScope,
  buildDefaultTsaControls,
  evaluateCcsSystem,
  evaluateCapAssessment,
  evaluateOtAccessOrPatch,
  evaluatePipelineIncident,
} = require('./pipesec-engine');
const {
  NON_WAIVABLE_CODES,
  evaluateCorridorGate,
  buildFleetOverview,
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
  buildTsaInspectionDossierBundle,
  exportTsaDossierHtml,
  exportCcsCsv,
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

function createPipeSecForgeServer(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'pipesecforge-state.json');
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

  function requireRegionAccess(actor, tsaRegion) {
    if (!canAccessTsaRegion(actor, tsaRegion)) {
      const err = new Error(
        `TSA Region scope "${actor.regionScope}" cannot access "${tsaRegion}" resources`
      );
      err.status = 403;
      err.code = 'REGION_SCOPE_FORBIDDEN';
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

  function assertSoD(creatorId, approverId, label) {
    if (creatorId && approverId && creatorId === approverId) {
      const err = new Error(`Separation of Duties (SoD) violation: creator cannot self-approve ${label}`);
      err.status = 409;
      err.code = 'SOD_VIOLATION';
      throw err;
    }
  }

  const server = http.createServer(async (req, res) => {
    try {
      const parsedUrl = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
      const pathname = parsedUrl.pathname;
      const method = req.method.toUpperCase();

      // Public Discovery & Static Routes
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          ok: true,
          product: 'PipeSecForge',
          standard: 'TSA SD Pipeline-2021-02E / 49 CFR Part 1586 / API 1164 3rd Ed. / PHMSA 49 CFR 192-195',
          version: '1.0.0',
          ts: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwksDocument(store.getState()));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const overview = buildFleetOverview(store.getState(), { regionScope: 'ALL' });
        res.setHeader('Access-Control-Allow-Origin', '*');
        return sendJson(res, 200, {
          product: 'PipeSecForge',
          standard: 'TSA SD Pipeline-2021-02E / API 1164',
          totalCorridors: overview.totalCorridors,
          corridorsPassed: overview.corridorsPassed,
          corridorsBlocked: overview.corridorsBlocked,
          corridorsFrozen: overview.corridorsFrozen,
          totalCcsSystems: overview.totalCcsSystems,
          generatedAt: overview.generatedAt,
        });
      }

      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStatic(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStatic(res, 'portal.html');
      }
      if (
        method === 'GET' &&
        (pathname === '/styles.css' || pathname === '/app.js' || pathname === '/portal.js' || pathname === '/widget.js')
      ) {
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
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, actor);
        return;
      }

      // Overview
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, 'overview:read');
        return sendJson(res, 200, buildFleetOverview(store.getState(), actor));
      }

      // Corridors CRUD & Gate
      if (method === 'GET' && pathname === '/api/corridors') {
        const actor = requireAuth(req, 'corridors:read');
        const state = store.getState();
        const items = state.corridors
          .filter((c) => canAccessTsaRegion(actor, c.tsaRegion))
          .map((c) => ({
            ...c,
            gate: evaluateCorridorGate(state, c.id),
          }));
        return sendJson(res, 200, { corridors: items });
      }

      if (method === 'POST' && pathname === '/api/corridors') {
        const actor = requireAuth(req, 'corridors:write');
        const body = await readJsonBody(req);
        const opidCheck = validatePhmsaOpid(body.phmsaOpid);
        if (!opidCheck.valid) {
          return sendJson(res, 400, { error: opidCheck.reason, code: 'INVALID_PHMSA_OPID' });
        }
        const zoneCheck = validateApi1164ZoneId(body.api1164ZoneId);
        if (!zoneCheck.valid) {
          return sendJson(res, 400, { error: zoneCheck.reason, code: 'INVALID_API1164_ZONE' });
        }

        const classified = classifyPipelineCorridorScope(body);
        requireRegionAccess(actor, classified.tsaRegion);

        const created = store.mutate((state) => {
          if (state.corridors.some((c) => c.phmsaOpid === opidCheck.normalized)) {
            const err = new Error(`PHMSA OPID "${opidCheck.normalized}" is already registered`);
            err.status = 409;
            err.code = 'DUPLICATE_PHMSA_OPID';
            throw err;
          }
          const id = body.id ? String(body.id).trim() : randomId('cor');
          const corridor = {
            id,
            name: String(body.name || `Pipeline Corridor ${opidCheck.normalized}`).trim(),
            operatorName: String(body.operatorName || 'Pipeline Operator LLC').trim(),
            phmsaOpid: opidCheck.normalized,
            api1164ZoneId: zoneCheck.normalized,
            ...classified,
            cipApprovedRef: String(body.cipApprovedRef || `TSA-CIP-2026-${opidCheck.digits}`).trim(),
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          state.corridors.push(corridor);
          const initialCtrlStatus = body.initialControlsVerified ? 'VERIFIED' : 'PENDING';
          const controls = buildDefaultTsaControls(corridor.id, corridor.tsaRegion, initialCtrlStatus);
          state.controls.push(...controls);
          appendAudit(state, {
            action: 'CORRIDOR_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: corridor.tsaRegion,
            resourceType: 'corridor',
            resourceId: corridor.id,
            summary: `Registered pipeline corridor ${corridor.name} (${corridor.phmsaOpid})`,
            details: { api1164ZoneId: corridor.api1164ZoneId, controlsGenerated: controls.length },
          });
          return { corridor, controlsCount: controls.length };
        });

        sseHub.broadcast('corridor.registered', created.corridor, created.corridor.tsaRegion);
        return sendJson(res, 201, {
          corridor: created.corridor,
          controlsGenerated: created.controlsCount,
          gate: evaluateCorridorGate(store.getState(), created.corridor.id),
        });
      }

      const gateMatch = pathname.match(/^\/api\/corridors\/([^/]+)\/gate$/);
      if (method === 'GET' && gateMatch) {
        const actor = requireAuth(req, 'corridors:read');
        const corridorId = decodeURIComponent(gateMatch[1]);
        const state = store.getState();
        const cor = state.corridors.find((c) => c.id === corridorId);
        if (!cor) return sendJson(res, 404, { error: 'Pipeline corridor not found', code: 'CORRIDOR_NOT_FOUND' });
        requireRegionAccess(actor, cor.tsaRegion);
        return sendJson(res, 200, evaluateCorridorGate(state, corridorId));
      }

      const certifyMatch = pathname.match(/^\/api\/corridors\/([^/]+)\/certify$/);
      if (method === 'POST' && certifyMatch) {
        const actor = requireAuth(req, 'corridors:certify');
        const corridorId = decodeURIComponent(certifyMatch[1]);
        const body = await readJsonBody(req);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'TSA_SD02E_CORRIDOR_CIP_CERTIFIED',
        ]);

        const out = store.mutate((state) => {
          const cor = state.corridors.find((c) => c.id === corridorId);
          if (!cor) {
            const err = new Error('Pipeline corridor not found');
            err.status = 404;
            err.code = 'CORRIDOR_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, cor.tsaRegion);
          const gate = evaluateCorridorGate(state, corridorId);
          if (gate.decision !== 'PASS') {
            const err = new Error(`Cannot certify corridor "${corridorId}" while gate is ${gate.decision}`);
            err.status = 409;
            err.code = 'CORRIDOR_GATE_NOT_PASS';
            throw err;
          }
          const cert = signCertificate(state, 'PSCR1', {
            type: 'TSA_SD02E_CORRIDOR_READINESS',
            corridorId: cor.id,
            phmsaOpid: cor.phmsaOpid,
            api1164ZoneId: cor.api1164ZoneId,
            tsaRegion: cor.tsaRegion,
            complianceTier: cor.complianceTier,
            controlsVerified: gate.controlsVerified,
            controlsTotal: gate.controlsTotal,
            esig,
          });
          cor.lastCertifiedAt = esig.signedAt;
          cor.lastCertifiedBy = actor.id;
          cor.readinessCertificate = cert.token;
          appendAudit(state, {
            action: 'CORRIDOR_CERTIFIED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: cor.tsaRegion,
            resourceType: 'corridor',
            resourceId: cor.id,
            summary: `Issued Ed25519 PSCR1 corridor readiness certificate for ${cor.name}`,
            details: { kid: cert.kid, signatureMeaning: esig.signatureMeaning },
          });
          return { corridor: cor, gate, certificate: cert.token, kid: cert.kid, esig };
        });

        await emitWebhookEvent(
          store.getState(),
          'corridor.certified',
          { corridorId, phmsaOpid: out.corridor.phmsaOpid, kid: out.kid },
          { allowLoopback: allowLoopbackWebhooks }
        );
        store.save();
        sseHub.broadcast('corridor.certified', { corridorId, kid: out.kid }, out.corridor.tsaRegion);
        return sendJson(res, 200, out);
      }

      const dossierJsonMatch = pathname.match(/^\/api\/corridors\/([^/]+)\/tsa-dossier$/);
      if (method === 'GET' && dossierJsonMatch) {
        const actor = requireAuth(req, 'exports:read');
        const corridorId = decodeURIComponent(dossierJsonMatch[1]);
        const state = store.getState();
        const cor = state.corridors.find((c) => c.id === corridorId);
        if (!cor) return sendJson(res, 404, { error: 'Pipeline corridor not found', code: 'CORRIDOR_NOT_FOUND' });
        requireRegionAccess(actor, cor.tsaRegion);
        return sendJson(res, 200, buildTsaInspectionDossierBundle(state, corridorId));
      }

      const dossierHtmlMatch = pathname.match(/^\/api\/corridors\/([^/]+)\/tsa-dossier\.html$/);
      if (method === 'GET' && dossierHtmlMatch) {
        const actor = requireAuth(req, 'exports:read');
        const corridorId = decodeURIComponent(dossierHtmlMatch[1]);
        const state = store.getState();
        const cor = state.corridors.find((c) => c.id === corridorId);
        if (!cor) return sendJson(res, 404, { error: 'Pipeline corridor not found', code: 'CORRIDOR_NOT_FOUND' });
        requireRegionAccess(actor, cor.tsaRegion);
        return sendText(res, 200, exportTsaDossierHtml(state, corridorId), 'text/html; charset=utf-8');
      }

      // Controls
      if (method === 'GET' && pathname === '/api/controls') {
        const actor = requireAuth(req, 'controls:read');
        const corridorId = parsedUrl.searchParams.get('corridorId');
        const controls = store
          .getState()
          .controls.filter(
            (c) =>
              canAccessTsaRegion(actor, c.tsaRegion) && (!corridorId || c.corridorId === corridorId)
          );
        return sendJson(res, 200, { controls });
      }

      const ctrlPatchMatch = pathname.match(/^\/api\/controls\/([^/]+)$/);
      if (method === 'PATCH' && ctrlPatchMatch) {
        const actor = requireAuth(req, 'controls:write');
        const ctrlId = decodeURIComponent(ctrlPatchMatch[1]);
        const body = await readJsonBody(req);
        const updated = store.mutate((state) => {
          const ctrl = state.controls.find((c) => c.id === ctrlId);
          if (!ctrl) {
            const err = new Error(`Control "${ctrlId}" not found`);
            err.status = 404;
            err.code = 'CONTROL_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, ctrl.tsaRegion);
          const allowed = new Set(['PENDING', 'IN_PROGRESS', 'VERIFIED', 'FAILED']);
          const nextStatus = String(body.status || ctrl.status).toUpperCase();
          if (!allowed.has(nextStatus)) {
            const err = new Error(`Invalid control status "${nextStatus}"`);
            err.status = 400;
            err.code = 'INVALID_STATUS';
            throw err;
          }
          ctrl.status = nextStatus;
          if (body.evidenceSummary !== undefined) ctrl.evidenceSummary = String(body.evidenceSummary);
          ctrl.updatedAt = new Date().toISOString();
          ctrl.updatedBy = actor.id;
          appendAudit(state, {
            action: 'CONTROL_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: ctrl.tsaRegion,
            resourceType: 'control',
            resourceId: ctrl.id,
            summary: `Updated TSA control ${ctrl.code} to ${ctrl.status}`,
          });
          return ctrl;
        });
        return sendJson(res, 200, { control: updated });
      }

      // Critical Cyber Systems (CCS) & API 1164 Zones
      if (method === 'GET' && pathname === '/api/ccs') {
        const actor = requireAuth(req, 'ccs:read');
        const corridorId = parsedUrl.searchParams.get('corridorId');
        const items = store
          .getState()
          .ccsSystems.filter(
            (s) => canAccessTsaRegion(actor, s.tsaRegion) && (!corridorId || s.corridorId === corridorId)
          )
          .map((s) => ({ ...s, evaluation: evaluateCcsSystem(s) }));
        return sendJson(res, 200, { ccsSystems: items });
      }

      if (method === 'POST' && pathname === '/api/ccs') {
        const actor = requireAuth(req, 'ccs:write');
        const body = await readJsonBody(req);
        const created = store.mutate((state) => {
          const cor = state.corridors.find((c) => c.id === body.corridorId);
          if (!cor) {
            const err = new Error(`Pipeline corridor "${body.corridorId}" not found`);
            err.status = 404;
            err.code = 'CORRIDOR_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, cor.tsaRegion);
          let zoneId = cor.api1164ZoneId;
          if (body.api1164ZoneId) {
            const zc = validateApi1164ZoneId(body.api1164ZoneId);
            if (!zc.valid) {
              const err = new Error(zc.reason);
              err.status = 400;
              err.code = 'INVALID_API1164_ZONE';
              throw err;
            }
            zoneId = zc.normalized;
          }
          const ccs = {
            id: randomId('ccs'),
            corridorId: cor.id,
            tsaRegion: cor.tsaRegion,
            name: String(body.name || 'SCADA Critical Cyber System').trim(),
            assetType: String(body.assetType || 'SCADA_RTU_PLC').toUpperCase(),
            vendorName: String(body.vendorName || 'Emerson Automation').trim(),
            api1164ZoneId: zoneId,
            purdueLevel: Number.isFinite(Number(body.purdueLevel)) ? Number(body.purdueLevel) : 2,
            itOtSegmentedDmz: Boolean(body.itOtSegmentedDmz),
            phishingResistantMfa: Boolean(body.phishingResistantMfa),
            connectedToEnterpriseIt: Boolean(body.connectedToEnterpriseIt),
            unidirectionalDiodeOrBreak: Boolean(body.unidirectionalDiodeOrBreak),
            passiveOtIdsActive: Boolean(body.passiveOtIdsActive),
            separateOtDirectory: Boolean(body.separateOtDirectory),
            firmwareSha256: String(body.firmwareSha256 || '').trim(),
            approvalStatus: 'PENDING_CISO',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          state.ccsSystems.push(ccs);
          appendAudit(state, {
            action: 'CCS_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: cor.tsaRegion,
            resourceType: 'ccs',
            resourceId: ccs.id,
            summary: `Registered CCS "${ccs.name}" in ${ccs.api1164ZoneId}`,
          });
          return ccs;
        });
        return sendJson(res, 201, { ccs: created, evaluation: evaluateCcsSystem(created) });
      }

      const ccsApproveMatch = pathname.match(/^\/api\/ccs\/([^/]+)\/approve$/);
      if (method === 'POST' && ccsApproveMatch) {
        const actor = requireAuth(req, 'ccs:approve');
        const ccsId = decodeURIComponent(ccsApproveMatch[1]);
        const body = await readJsonBody(req);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'API1164_CCS_SEGMENTATION_APPROVED',
        ]);

        const out = store.mutate((state) => {
          const ccs = state.ccsSystems.find((s) => s.id === ccsId);
          if (!ccs) {
            const err = new Error(`CCS "${ccsId}" not found`);
            err.status = 404;
            err.code = 'CCS_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, ccs.tsaRegion);
          assertSoD(ccs.createdBy, actor.id, 'CCS segmentation approval');

          if (body.itOtSegmentedDmz !== undefined) ccs.itOtSegmentedDmz = Boolean(body.itOtSegmentedDmz);
          if (body.phishingResistantMfa !== undefined) ccs.phishingResistantMfa = Boolean(body.phishingResistantMfa);
          if (body.unidirectionalDiodeOrBreak !== undefined) {
            ccs.unidirectionalDiodeOrBreak = Boolean(body.unidirectionalDiodeOrBreak);
          }
          if (body.passiveOtIdsActive !== undefined) ccs.passiveOtIdsActive = Boolean(body.passiveOtIdsActive);
          if (body.separateOtDirectory !== undefined) ccs.separateOtDirectory = Boolean(body.separateOtDirectory);
          if (body.firmwareSha256 !== undefined) ccs.firmwareSha256 = String(body.firmwareSha256).trim();

          const candidate = { ...ccs, approvalStatus: 'APPROVED' };
          const ev = evaluateCcsSystem(candidate);
          if (!ev.compliant) {
            const err = new Error(`CCS approval blocked: ${ev.blockers.join('; ')}`);
            err.status = 409;
            err.code = 'CCS_CONTROLS_INCOMPLETE';
            throw err;
          }

          ccs.approvalStatus = 'APPROVED';
          ccs.approvedBy = actor.id;
          ccs.approvedAt = esig.signedAt;
          const cert = signCertificate(state, 'PSCS1', {
            ccsId: ccs.id,
            corridorId: ccs.corridorId,
            api1164ZoneId: ccs.api1164ZoneId,
            purdueLevel: ccs.purdueLevel,
            firmwareSha256: ccs.firmwareSha256,
            esig,
          });
          ccs.certificate = cert.token;
          appendAudit(state, {
            action: 'CCS_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: ccs.tsaRegion,
            resourceType: 'ccs',
            resourceId: ccs.id,
            summary: `Dual-control approved CCS "${ccs.name}" (PSCS1)`,
          });
          return { ccs, evaluation: ev, certificate: cert.token, kid: cert.kid, esig };
        });

        sseHub.broadcast('ccs.approved', { ccsId, corridorId: out.ccs.corridorId }, out.ccs.tsaRegion);
        return sendJson(res, 200, out);
      }

      // CAP 1/3 Rolling Audits & CCRP Island-Mode Drills
      if (method === 'GET' && pathname === '/api/assessments') {
        const actor = requireAuth(req, 'assessments:read');
        const corridorId = parsedUrl.searchParams.get('corridorId');
        const items = store
          .getState()
          .assessments.filter(
            (a) => canAccessTsaRegion(actor, a.tsaRegion) && (!corridorId || a.corridorId === corridorId)
          )
          .map((a) => ({ ...a, evaluation: evaluateCapAssessment(a) }));
        return sendJson(res, 200, { assessments: items });
      }

      if (method === 'POST' && pathname === '/api/assessments') {
        const actor = requireAuth(req, 'assessments:write');
        const body = await readJsonBody(req);
        const created = store.mutate((state) => {
          const cor = state.corridors.find((c) => c.id === body.corridorId);
          if (!cor) {
            const err = new Error(`Pipeline corridor "${body.corridorId}" not found`);
            err.status = 404;
            err.code = 'CORRIDOR_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, cor.tsaRegion);
          const asm = {
            id: randomId('cap'),
            corridorId: cor.id,
            tsaRegion: cor.tsaRegion,
            stage: String(body.stage || 'CCRP_ISLAND_MODE_DRILL').toUpperCase(),
            title: String(body.title || 'TSA CAP / CCRP Island-Mode Assessment').trim(),
            annualCoveragePct: Number(body.annualCoveragePct || 0),
            criticalFindingsCount: Number(body.criticalFindingsCount || 0),
            highFindingsCount: Number(body.highFindingsCount || 0),
            islandModeManualOpVerified: Boolean(body.islandModeManualOpVerified),
            itOtDisconnectMinutes:
              body.itOtDisconnectMinutes !== undefined ? Number(body.itOtDisconnectMinutes) : 30,
            goldenBackupOfflineVerified: Boolean(body.goldenBackupOfflineVerified),
            goldenScadaImageSha256: String(body.goldenScadaImageSha256 || '').trim(),
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          state.assessments.push(asm);
          appendAudit(state, {
            action: 'CAP_ASSESSMENT_SUBMITTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: cor.tsaRegion,
            resourceType: 'assessment',
            resourceId: asm.id,
            summary: `Submitted ${asm.stage}: "${asm.title}"`,
          });
          return asm;
        });
        return sendJson(res, 201, { assessment: created, evaluation: evaluateCapAssessment(created) });
      }

      const asmApproveMatch = pathname.match(/^\/api\/assessments\/([^/]+)\/approve$/);
      if (method === 'POST' && asmApproveMatch) {
        const actor = requireAuth(req, 'assessments:approve');
        const asmId = decodeURIComponent(asmApproveMatch[1]);
        const body = await readJsonBody(req);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'CAP_CCRP_ISLAND_DRILL_APPROVED',
        ]);

        const out = store.mutate((state) => {
          const asm = state.assessments.find((a) => a.id === asmId);
          if (!asm) {
            const err = new Error(`Assessment "${asmId}" not found`);
            err.status = 404;
            err.code = 'ASSESSMENT_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, asm.tsaRegion);
          assertSoD(asm.createdBy, actor.id, 'CAP/CCRP assessment approval');

          if (body.criticalFindingsCount !== undefined) asm.criticalFindingsCount = Number(body.criticalFindingsCount);
          if (body.annualCoveragePct !== undefined) asm.annualCoveragePct = Number(body.annualCoveragePct);
          if (body.islandModeManualOpVerified !== undefined) {
            asm.islandModeManualOpVerified = Boolean(body.islandModeManualOpVerified);
          }
          if (body.itOtDisconnectMinutes !== undefined) {
            asm.itOtDisconnectMinutes = Number(body.itOtDisconnectMinutes);
          }
          if (body.goldenBackupOfflineVerified !== undefined) {
            asm.goldenBackupOfflineVerified = Boolean(body.goldenBackupOfflineVerified);
          }
          if (body.goldenScadaImageSha256 !== undefined) {
            asm.goldenScadaImageSha256 = String(body.goldenScadaImageSha256).trim();
          }

          const candidate = { ...asm, status: 'APPROVED' };
          const ev = evaluateCapAssessment(candidate);
          if (!ev.ready) {
            const err = new Error(`CAP/CCRP release gate failed: ${ev.blockers.join('; ')}`);
            err.status = 409;
            err.code = 'CAP_CCRP_GATE_FAILED';
            throw err;
          }

          asm.status = 'APPROVED';
          asm.approvedBy = actor.id;
          asm.approvedAt = esig.signedAt;
          const cert = signCertificate(state, 'PSCP1', {
            assessmentId: asm.id,
            corridorId: asm.corridorId,
            stage: asm.stage,
            annualCoveragePct: asm.annualCoveragePct,
            itOtDisconnectMinutes: asm.itOtDisconnectMinutes,
            goldenScadaImageSha256: asm.goldenScadaImageSha256,
            esig,
          });
          asm.certificate = cert.token;
          appendAudit(state, {
            action: 'CAP_ASSESSMENT_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: asm.tsaRegion,
            resourceType: 'assessment',
            resourceId: asm.id,
            summary: `Approved ${asm.stage} "${asm.title}" (PSCP1)`,
          });
          return { assessment: asm, evaluation: ev, certificate: cert.token, kid: cert.kid, esig };
        });

        return sendJson(res, 200, out);
      }

      // Vendor Remote Access & Pipeline OT Patch SLAs
      if (method === 'GET' && pathname === '/api/access') {
        const actor = requireAuth(req, 'access:read');
        const corridorId = parsedUrl.searchParams.get('corridorId');
        const items = store
          .getState()
          .otAccessItems.filter(
            (m) => canAccessTsaRegion(actor, m.tsaRegion) && (!corridorId || m.corridorId === corridorId)
          )
          .map((m) => ({ ...m, evaluation: evaluateOtAccessOrPatch(m) }));
        return sendJson(res, 200, { items });
      }

      if (method === 'POST' && pathname === '/api/access') {
        const actor = requireAuth(req, 'access:write');
        const body = await readJsonBody(req);
        const created = store.mutate((state) => {
          const cor = state.corridors.find((c) => c.id === body.corridorId);
          if (!cor) {
            const err = new Error(`Pipeline corridor "${body.corridorId}" not found`);
            err.status = 404;
            err.code = 'CORRIDOR_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, cor.tsaRegion);
          const kind = String(body.kind || 'VENDOR_REMOTE_SESSION').toUpperCase();
          const item = {
            id: randomId('otx'),
            corridorId: cor.id,
            tsaRegion: cor.tsaRegion,
            kind,
            title: String(body.title || 'Pipeline SCADA Remote Access / Patch').trim(),
            vendorName: String(body.vendorName || '').trim(),
            cveId: String(body.cveId || '').trim(),
            severity: String(body.severity || 'CRITICAL').toUpperCase(),
            controlRoomAuthorized: Boolean(body.controlRoomAuthorized),
            mfaAndJumpHostRecorded: Boolean(body.mfaAndJumpHostRecorded),
            noDirectInternetExposure: Boolean(body.noDirectInternetExposure),
            expiresAt: body.expiresAt || new Date(Date.now() + 8 * 3600 * 1000).toISOString(),
            discoveredAt: body.discoveredAt || new Date().toISOString(),
            compensatingControls: String(body.compensatingControls || '').trim(),
            status: 'OPEN',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          state.otAccessItems.push(item);
          appendAudit(state, {
            action: 'OT_ACCESS_OR_PATCH_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: cor.tsaRegion,
            resourceType: 'ot_access',
            resourceId: item.id,
            summary: `Created ${item.kind}: "${item.title}"`,
          });
          return item;
        });
        return sendJson(res, 201, { item: created, evaluation: evaluateOtAccessOrPatch(created) });
      }

      const accessApproveMatch = pathname.match(/^\/api\/access\/([^/]+)\/approve$/);
      if (method === 'POST' && accessApproveMatch) {
        const actor = requireAuth(req, 'access:approve');
        const itemId = decodeURIComponent(accessApproveMatch[1]);
        const body = await readJsonBody(req);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'SCADA_OT_ACCESS_PATCH_APPROVED',
        ]);

        const out = store.mutate((state) => {
          const item = state.otAccessItems.find((m) => m.id === itemId);
          if (!item) {
            const err = new Error(`OT access/patch item "${itemId}" not found`);
            err.status = 404;
            err.code = 'ACCESS_ITEM_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, item.tsaRegion);
          assertSoD(item.createdBy, actor.id, 'OT remote access / patch approval');

          if (body.controlRoomAuthorized !== undefined) item.controlRoomAuthorized = Boolean(body.controlRoomAuthorized);
          if (body.mfaAndJumpHostRecorded !== undefined) {
            item.mfaAndJumpHostRecorded = Boolean(body.mfaAndJumpHostRecorded);
          }
          if (body.noDirectInternetExposure !== undefined) {
            item.noDirectInternetExposure = Boolean(body.noDirectInternetExposure);
          }
          if (body.compensatingControls !== undefined) {
            item.compensatingControls = String(body.compensatingControls).trim();
          }

          const targetStatus =
            body.status || (item.kind === 'PIPELINE_OT_PATCH' ? 'PATCHED' : 'APPROVED');
          const candidate = { ...item, status: String(targetStatus).toUpperCase() };
          const ev = evaluateOtAccessOrPatch(candidate);
          if (!ev.compliant) {
            const err = new Error(`OT access/patch approval blocked: ${ev.blockers.join('; ')}`);
            err.status = 409;
            err.code = 'OT_ACCESS_PATCH_BLOCKED';
            throw err;
          }

          item.status = candidate.status;
          item.approvedBy = actor.id;
          item.approvedAt = esig.signedAt;
          const cert = signCertificate(state, 'PSOT1', {
            itemId: item.id,
            corridorId: item.corridorId,
            kind: item.kind,
            status: item.status,
            cveId: item.cveId || null,
            esig,
          });
          item.certificate = cert.token;
          appendAudit(state, {
            action: 'OT_ACCESS_OR_PATCH_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: item.tsaRegion,
            resourceType: 'ot_access',
            resourceId: item.id,
            summary: `Approved ${item.kind} (${item.status}) — PSOT1`,
          });
          return { item, evaluation: ev, certificate: cert.token, kid: cert.kid, esig };
        });

        return sendJson(res, 200, out);
      }

      // 24h CISA & TSA Cyber Incident Studio
      if (method === 'GET' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:read');
        const corridorId = parsedUrl.searchParams.get('corridorId');
        const items = store
          .getState()
          .incidents.filter(
            (i) => canAccessTsaRegion(actor, i.tsaRegion) && (!corridorId || i.corridorId === corridorId)
          )
          .map((i) => ({ ...i, evaluation: evaluatePipelineIncident(i) }));
        return sendJson(res, 200, { incidents: items });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:write');
        const body = await readJsonBody(req);
        const created = store.mutate((state) => {
          const cor = state.corridors.find((c) => c.id === body.corridorId);
          if (!cor) {
            const err = new Error(`Pipeline corridor "${body.corridorId}" not found`);
            err.status = 404;
            err.code = 'CORRIDOR_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, cor.tsaRegion);
          const inc = {
            id: randomId('inc'),
            corridorId: cor.id,
            tsaRegion: cor.tsaRegion,
            category: String(body.category || 'SCADA_HOST_RANSOMWARE').toUpperCase(),
            severity: String(body.severity || 'CRITICAL').toUpperCase(),
            status: 'OPEN',
            detectedAt: body.detectedAt || new Date().toISOString(),
            cisaNotifiedAt: body.cisaNotifiedAt || null,
            tsaCoordNotifiedAt: body.tsaCoordNotifiedAt || null,
            islandModeFallbackReady: Boolean(body.islandModeFallbackReady),
            summary: String(body.summary || 'Pipeline SCADA/OT cybersecurity incident').trim(),
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          state.incidents.unshift(inc);
          appendAudit(state, {
            action: 'PIPELINE_INCIDENT_OPENED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: cor.tsaRegion,
            resourceType: 'incident',
            resourceId: inc.id,
            summary: `Opened ${inc.severity} ${inc.category} incident on ${cor.name}`,
          });
          return inc;
        });

        await emitWebhookEvent(
          store.getState(),
          'incident.opened',
          { incidentId: created.id, corridorId: created.corridorId, category: created.category },
          { allowLoopback: allowLoopbackWebhooks }
        );
        store.save();
        sseHub.broadcast('incident.opened', created, created.tsaRegion);
        return sendJson(res, 201, { incident: created, evaluation: evaluatePipelineIncident(created) });
      }

      const incNotifyMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/notify$/);
      if (method === 'POST' && incNotifyMatch) {
        const actor = requireAuth(req, 'incidents:write');
        const incId = decodeURIComponent(incNotifyMatch[1]);
        const body = await readJsonBody(req);
        const updated = store.mutate((state) => {
          const inc = state.incidents.find((i) => i.id === incId);
          if (!inc) {
            const err = new Error(`Incident "${incId}" not found`);
            err.status = 404;
            err.code = 'INCIDENT_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, inc.tsaRegion);
          const nowIso = new Date().toISOString();
          if (body.cisaNotified !== false) inc.cisaNotifiedAt = inc.cisaNotifiedAt || nowIso;
          if (body.tsaCoordNotified !== false) inc.tsaCoordNotifiedAt = inc.tsaCoordNotifiedAt || nowIso;
          if (body.islandModeFallbackReady !== undefined) {
            inc.islandModeFallbackReady = Boolean(body.islandModeFallbackReady);
          }
          if (body.cisaTrackingNumber) inc.cisaTrackingNumber = String(body.cisaTrackingNumber).trim();
          inc.status = 'REPORTED_CONTAINED';
          appendAudit(state, {
            action: 'INCIDENT_CISA_TSA_NOTIFIED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: inc.tsaRegion,
            resourceType: 'incident',
            resourceId: inc.id,
            summary: `Filed 24h CISA & TSA Cybersecurity Coordinator notifications for ${inc.id}`,
          });
          return inc;
        });
        return sendJson(res, 200, { incident: updated, evaluation: evaluatePipelineIncident(updated) });
      }

      const incCloseMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/);
      if (method === 'POST' && incCloseMatch) {
        const actor = requireAuth(req, 'incidents:close');
        const incId = decodeURIComponent(incCloseMatch[1]);
        const body = await readJsonBody(req);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'CISA_24H_PIPELINE_INCIDENT_CLOSED',
        ]);

        const out = store.mutate((state) => {
          const inc = state.incidents.find((i) => i.id === incId);
          if (!inc) {
            const err = new Error(`Incident "${incId}" not found`);
            err.status = 404;
            err.code = 'INCIDENT_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, inc.tsaRegion);
          assertSoD(inc.createdBy, actor.id, 'pipeline cyber incident closure');
          if (!inc.cisaNotifiedAt || !inc.tsaCoordNotifiedAt) {
            const err = new Error('Cannot close pipeline incident before filing CISA & TSA Coordinator notifications');
            err.status = 409;
            err.code = 'REGULATOR_NOTIFICATION_REQUIRED';
            throw err;
          }
          inc.status = 'CLOSED';
          inc.closedBy = actor.id;
          inc.closedAt = esig.signedAt;
          inc.rootCause = String(body.rootCause || 'Contained, eradicated, and SCADA golden baseline verified').trim();
          const cert = signCertificate(state, 'PSIN1', {
            incidentId: inc.id,
            corridorId: inc.corridorId,
            category: inc.category,
            cisaNotifiedAt: inc.cisaNotifiedAt,
            tsaCoordNotifiedAt: inc.tsaCoordNotifiedAt,
            esig,
          });
          inc.certificate = cert.token;
          appendAudit(state, {
            action: 'PIPELINE_INCIDENT_CLOSED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: inc.tsaRegion,
            resourceType: 'incident',
            resourceId: inc.id,
            summary: `Dual-control closed incident ${inc.id} (PSIN1)`,
          });
          return { incident: inc, certificate: cert.token, kid: cert.kid, esig };
        });

        return sendJson(res, 200, out);
      }

      // SCADA & Pipeline OT Vendors
      if (method === 'GET' && pathname === '/api/vendors') {
        const actor = requireAuth(req, 'vendors:read');
        const items = store
          .getState()
          .scadaVendors.filter((v) => canAccessTsaRegion(actor, v.tsaRegion));
        return sendJson(res, 200, { vendors: items });
      }

      if (method === 'POST' && pathname === '/api/vendors') {
        const actor = requireAuth(req, 'vendors:write');
        const body = await readJsonBody(req);
        const created = store.mutate((state) => {
          let tsaRegion = String(body.tsaRegion || 'TSA_REGION_SOUTH').toUpperCase();
          if (body.corridorId && body.corridorId !== 'CORRIDOR_ALL') {
            const cor = state.corridors.find((c) => c.id === body.corridorId);
            if (!cor) {
              const err = new Error(`Pipeline corridor "${body.corridorId}" not found`);
              err.status = 404;
              err.code = 'CORRIDOR_NOT_FOUND';
              throw err;
            }
            tsaRegion = cor.tsaRegion;
          }
          requireRegionAccess(actor, tsaRegion);
          const vnd = {
            id: randomId('vnd'),
            corridorId: body.corridorId || 'CORRIDOR_ALL',
            tsaRegion,
            vendorName: String(body.vendorName || 'Pipeline SCADA Vendor').trim(),
            productLine: String(body.productLine || 'SCADA/RTU/PLC Suite').trim(),
            iec62443Certified: Boolean(body.iec62443Certified),
            signedFirmwarePolicy: Boolean(body.signedFirmwarePolicy),
            cisa24hAdvisorySla: Boolean(body.cisa24hAdvisorySla),
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          state.scadaVendors.push(vnd);
          appendAudit(state, {
            action: 'SCADA_VENDOR_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: tsaRegion,
            resourceType: 'vendor',
            resourceId: vnd.id,
            summary: `Registered SCADA/OT vendor "${vnd.vendorName}"`,
          });
          return vnd;
        });
        return sendJson(res, 201, { vendor: created });
      }

      const vndApproveMatch = pathname.match(/^\/api\/vendors\/([^/]+)\/approve$/);
      if (method === 'POST' && vndApproveMatch) {
        const actor = requireAuth(req, 'vendors:approve');
        const vndId = decodeURIComponent(vndApproveMatch[1]);
        const body = await readJsonBody(req);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'SCADA_OT_VENDOR_APPROVED',
        ]);

        const out = store.mutate((state) => {
          const vnd = state.scadaVendors.find((v) => v.id === vndId);
          if (!vnd) {
            const err = new Error(`SCADA vendor "${vndId}" not found`);
            err.status = 404;
            err.code = 'VENDOR_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, vnd.tsaRegion);
          assertSoD(vnd.createdBy, actor.id, 'SCADA vendor approval');
          vnd.status = 'APPROVED';
          vnd.approvedBy = actor.id;
          vnd.approvedAt = esig.signedAt;
          const cert = signCertificate(state, 'PSVN1', {
            vendorId: vnd.id,
            vendorName: vnd.vendorName,
            corridorId: vnd.corridorId,
            iec62443Certified: vnd.iec62443Certified,
            esig,
          });
          vnd.certificate = cert.token;
          appendAudit(state, {
            action: 'SCADA_VENDOR_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: vnd.tsaRegion,
            resourceType: 'vendor',
            resourceId: vnd.id,
            summary: `Approved SCADA vendor "${vnd.vendorName}" (PSVN1)`,
          });
          return { vendor: vnd, certificate: cert.token, kid: cert.kid, esig };
        });

        return sendJson(res, 200, out);
      }

      // TSA Alternative Measures / Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:read');
        const items = store.getState().waivers.filter((w) => canAccessTsaRegion(actor, w.tsaRegion));
        return sendJson(res, 200, { waivers: items });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:write');
        const body = await readJsonBody(req);
        const waivedRef = String(body.waivedRef || '').trim().toUpperCase();
        if (!waivedRef) {
          return sendJson(res, 400, { error: 'waivedRef is required', code: 'MISSING_WAIVED_REF' });
        }
        if (NON_WAIVABLE_CODES.has(waivedRef)) {
          return sendJson(res, 403, {
            error: `Statutory TSA SD-02E / SD-01D control "${waivedRef}" cannot be waived via Alternative Measure`,
            code: 'NON_WAIVABLE_CONTROL',
          });
        }
        const created = store.mutate((state) => {
          const cor = state.corridors.find((c) => c.id === body.corridorId);
          if (!cor) {
            const err = new Error(`Pipeline corridor "${body.corridorId}" not found`);
            err.status = 404;
            err.code = 'CORRIDOR_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, cor.tsaRegion);
          const waiver = {
            id: randomId('wav'),
            corridorId: cor.id,
            tsaRegion: cor.tsaRegion,
            waivedRef,
            justification: String(body.justification || 'TSA SD-02E Alternative Measure with compensating controls').trim(),
            compensatingControls: String(body.compensatingControls || 'Hardware firewall ACL + 24/7 SOC DPI').trim(),
            expiresAt: body.expiresAt || new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString(),
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          state.waivers.push(waiver);
          appendAudit(state, {
            action: 'TSA_ALT_MEASURE_REQUESTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: cor.tsaRegion,
            resourceType: 'waiver',
            resourceId: waiver.id,
            summary: `Requested TSA Alternative Measure for ${waiver.waivedRef}`,
          });
          return waiver;
        });
        return sendJson(res, 201, { waiver: created });
      }

      const wavApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && wavApproveMatch) {
        const actor = requireAuth(req, 'waivers:approve');
        const wavId = decodeURIComponent(wavApproveMatch[1]);
        const body = await readJsonBody(req);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'TSA_ALTERNATIVE_MEASURE_APPROVED',
        ]);

        const out = store.mutate((state) => {
          const wav = state.waivers.find((w) => w.id === wavId);
          if (!wav) {
            const err = new Error(`Waiver "${wavId}" not found`);
            err.status = 404;
            err.code = 'WAIVER_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, wav.tsaRegion);
          assertSoD(wav.createdBy, actor.id, 'TSA Alternative Measure approval');
          wav.status = 'APPROVED';
          wav.approvedBy = actor.id;
          wav.approvedAt = esig.signedAt;
          const cert = signCertificate(state, 'PSWA1', {
            waiverId: wav.id,
            corridorId: wav.corridorId,
            waivedRef: wav.waivedRef,
            expiresAt: wav.expiresAt,
            esig,
          });
          wav.certificate = cert.token;
          appendAudit(state, {
            action: 'TSA_ALT_MEASURE_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: wav.tsaRegion,
            resourceType: 'waiver',
            resourceId: wav.id,
            summary: `Approved TSA Alternative Measure ${wav.waivedRef} (PSWA1)`,
          });
          return { waiver: wav, certificate: cert.token, kid: cert.kid, esig };
        });

        return sendJson(res, 200, out);
      }

      // Governance Freezes
      if (method === 'GET' && pathname === '/api/freezes') {
        const actor = requireAuth(req, 'overview:read');
        const freezes = store.getState().freezes.filter((f) => canAccessTsaRegion(actor, f.tsaRegion));
        return sendJson(res, 200, { freezes });
      }

      if (method === 'POST' && pathname === '/api/freezes') {
        const actor = requireAuth(req, 'governance:freeze');
        const body = await readJsonBody(req);
        const created = store.mutate((state) => {
          let tsaRegion = 'ALL';
          const corridorId = body.corridorId || 'ALL';
          if (corridorId !== 'ALL') {
            const cor = state.corridors.find((c) => c.id === corridorId);
            if (!cor) {
              const err = new Error(`Pipeline corridor "${corridorId}" not found`);
              err.status = 404;
              err.code = 'CORRIDOR_NOT_FOUND';
              throw err;
            }
            tsaRegion = cor.tsaRegion;
          }
          requireRegionAccess(actor, tsaRegion);
          const freeze = {
            id: randomId('frz'),
            corridorId,
            tsaRegion,
            reason: String(body.reason || 'TSA / CISA Emergency Pipeline SCADA Change Freeze').trim(),
            active: true,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          state.freezes.unshift(freeze);
          appendAudit(state, {
            action: 'CORRIDOR_FREEZE_ACTIVATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: tsaRegion,
            resourceType: 'freeze',
            resourceId: freeze.id,
            summary: `Activated freeze on ${corridorId}: ${freeze.reason}`,
          });
          return freeze;
        });
        sseHub.broadcast('freeze.activated', created, created.tsaRegion);
        return sendJson(res, 201, { freeze: created });
      }

      const freezeLiftMatch = pathname.match(/^\/api\/freezes\/([^/]+)\/lift$/);
      if (method === 'POST' && freezeLiftMatch) {
        const actor = requireAuth(req, 'governance:freeze');
        const freezeId = decodeURIComponent(freezeLiftMatch[1]);
        const updated = store.mutate((state) => {
          const frz = state.freezes.find((f) => f.id === freezeId);
          if (!frz) {
            const err = new Error(`Freeze "${freezeId}" not found`);
            err.status = 404;
            err.code = 'FREEZE_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, frz.tsaRegion);
          frz.active = false;
          frz.liftedBy = actor.id;
          frz.liftedAt = new Date().toISOString();
          appendAudit(state, {
            action: 'CORRIDOR_FREEZE_LIFTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: frz.tsaRegion,
            resourceType: 'freeze',
            resourceId: frz.id,
            summary: `Lifted corridor freeze ${frz.id}`,
          });
          return frz;
        });
        return sendJson(res, 200, { freeze: updated });
      }

      // Corridor Posture Radar
      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, 'radar:run');
        const report = store.mutate((state) => {
          const r = runCorridorRadar(state, actor);
          appendAudit(state, {
            action: 'CORRIDOR_RADAR_EXECUTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: actor.regionScope || 'ALL',
            resourceType: 'radar',
            resourceId: r.kid,
            summary: `Executed Corridor Posture Radar: ${r.corridorsPassed}/${r.totalCorridors} PASS, ${r.alertsCount} alerts (PSPR1)`,
          });
          return r;
        });
        sseHub.broadcast('radar.completed', { alertsCount: report.alertsCount, kid: report.kid }, actor.regionScope || 'ALL');
        return sendJson(res, 200, report);
      }

      if (method === 'GET' && pathname === '/api/radar/runs') {
        const actor = requireAuth(req, 'overview:read');
        return sendJson(res, 200, { runs: store.getState().radarRuns || [] });
      }

      // 10-Year AES-256-GCM TSA/PHMSA SSI Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:read');
        const state = store.getState();
        const records = ((state.vault && state.vault.records) || [])
          .filter((r) => canAccessTsaRegion(actor, r.tsaRegion))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, {
          activeKekId: state.vault ? state.vault.activeKekId : null,
          records,
        });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:write');
        const body = await readJsonBody(req);
        const meta = store.mutate((state) => {
          let tsaRegion = String(body.tsaRegion || 'TSA_REGION_SOUTH').toUpperCase();
          if (body.corridorId && body.corridorId !== 'global') {
            const cor = state.corridors.find((c) => c.id === body.corridorId);
            if (cor) tsaRegion = cor.tsaRegion;
          }
          requireRegionAccess(actor, tsaRegion);
          const rec = storeVaultDocument(state, { ...body, tsaRegion }, actor);
          appendAudit(state, {
            action: 'VAULT_DOCUMENT_STORED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: tsaRegion,
            resourceType: 'vault',
            resourceId: rec.id,
            summary: `Encrypted TSA/PHMSA SSI evidence "${rec.title}" (${rec.retentionMonths}m retention)`,
          });
          return rec;
        });
        return sendJson(res, 201, { record: meta });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, 'vault:rotate');
        const result = store.mutate((state) => {
          const rot = rotateVaultKek(state, actor);
          appendAudit(state, {
            action: 'VAULT_KEK_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'vault',
            resourceId: rot.newKekId,
            summary: `Rotated Vault KEK (${rot.rewrapped} DEKs rewrapped)`,
          });
          return rot;
        });
        return sendJson(res, 200, result);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        const actor = requireAuth(req, 'vault:decrypt');
        const recId = decodeURIComponent(vaultDecryptMatch[1]);
        const state = store.getState();
        const found = (state.vault && state.vault.records || []).find((r) => r.id === recId);
        if (found) requireRegionAccess(actor, found.tsaRegion);
        const decrypted = decryptVaultDocument(state, recId);
        store.mutate((s) => {
          appendAudit(s, {
            action: 'VAULT_DOCUMENT_DECRYPTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: decrypted.tsaRegion,
            resourceType: 'vault',
            resourceId: recId,
            summary: `Decrypted SSI vault document ${recId}`,
          });
        });
        return sendJson(res, 200, decrypted);
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, 'vault:hold');
        const recId = decodeURIComponent(vaultHoldMatch[1]);
        const body = await readJsonBody(req);
        const updated = store.mutate((state) => {
          const meta = setVaultLegalHold(state, recId, body.legalHold !== false, body.reason);
          appendAudit(state, {
            action: meta.legalHold ? 'VAULT_LEGAL_HOLD_SET' : 'VAULT_LEGAL_HOLD_RELEASED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: meta.tsaRegion,
            resourceType: 'vault',
            resourceId: recId,
            summary: `Updated TSA/PHMSA legal hold on ${recId}: ${meta.legalHold}`,
          });
          return meta;
        });
        return sendJson(res, 200, { record: updated });
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, 'vault:shred');
        const recId = decodeURIComponent(vaultShredMatch[1]);
        const body = await readJsonBody(req);
        const shredded = store.mutate((state) => {
          const meta = shredVaultDocument(state, recId, {
            overrideRetention: Boolean(body.overrideRetention),
          });
          appendAudit(state, {
            action: 'VAULT_DOCUMENT_SHREDDED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: meta.tsaRegion,
            resourceType: 'vault',
            resourceId: recId,
            summary: `Cryptographically shredded vault document ${recId}`,
          });
          return meta;
        });
        return sendJson(res, 200, { record: shredded });
      }

      // External Portal Admin & Zero-Leakage Endpoints
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const invites = store
          .getState()
          .portalInvites.filter((i) => canAccessTsaRegion(actor, i.tsaRegion))
          .map((i) => ({
            id: i.id,
            inviteCode: i.inviteCode,
            portalRole: i.portalRole,
            organization: i.organization,
            corridorId: i.corridorId,
            tsaRegion: i.tsaRegion,
            status: i.status,
            expiresAt: i.expiresAt,
            createdAt: i.createdAt,
          }));
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        const created = store.mutate((state) => {
          const cor = state.corridors.find((c) => c.id === body.corridorId);
          if (!cor) {
            const err = new Error(`Pipeline corridor "${body.corridorId}" not found`);
            err.status = 404;
            err.code = 'CORRIDOR_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, cor.tsaRegion);
          const rawPin = String(body.pin || '902105').trim();
          const invite = {
            id: randomId('inv'),
            inviteCode: String(body.inviteCode || `TSA-${Math.floor(1000 + Math.random() * 9000)}`).toUpperCase(),
            pinHash: hashSecretPin(rawPin),
            portalRole: String(body.portalRole || 'TSA_INSPECTOR').toUpperCase(),
            organization: String(body.organization || 'TSA Surface Security Inspector').trim(),
            corridorId: cor.id,
            tsaRegion: cor.tsaRegion,
            status: 'ACTIVE',
            expiresAt: body.expiresAt || new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString(),
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          state.portalInvites.push(invite);
          appendAudit(state, {
            action: 'PORTAL_INVITE_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: cor.tsaRegion,
            resourceType: 'portal_invite',
            resourceId: invite.id,
            summary: `Created scoped external portal invite ${invite.inviteCode} (${invite.portalRole})`,
          });
          return {
            id: invite.id,
            inviteCode: invite.inviteCode,
            portalRole: invite.portalRole,
            organization: invite.organization,
            corridorId: invite.corridorId,
            tsaRegion: invite.tsaRegion,
            status: invite.status,
            expiresAt: invite.expiresAt,
          };
        });
        return sendJson(res, 201, { invite: created });
      }

      const inviteRevokeMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && inviteRevokeMatch) {
        const actor = requireAuth(req, 'portal:admin');
        const invId = decodeURIComponent(inviteRevokeMatch[1]);
        const updated = store.mutate((state) => {
          const inv = state.portalInvites.find((i) => i.id === invId);
          if (!inv) {
            const err = new Error(`Invite "${invId}" not found`);
            err.status = 404;
            err.code = 'INVITE_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, inv.tsaRegion);
          inv.status = 'REVOKED';
          inv.revokedAt = new Date().toISOString();
          appendAudit(state, {
            action: 'PORTAL_INVITE_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: inv.tsaRegion,
            resourceType: 'portal_invite',
            resourceId: inv.id,
            summary: `Revoked external portal invite ${inv.inviteCode}`,
          });
          return { id: inv.id, inviteCode: inv.inviteCode, status: inv.status };
        });
        return sendJson(res, 200, { invite: updated });
      }

      if (method === 'POST' && pathname === '/api/portal/tokens/revoke') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        if (!body.jti) return sendJson(res, 400, { error: 'jti required', code: 'MISSING_JTI' });
        store.mutate((state) => {
          if (!Array.isArray(state.revokedJtis)) state.revokedJtis = [];
          if (!state.revokedJtis.includes(body.jti)) state.revokedJtis.push(body.jti);
          appendAudit(state, {
            action: 'PORTAL_TOKEN_JTI_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'portal_token',
            resourceId: body.jti,
            summary: `Immediately revoked external portal JTI ${body.jti}`,
          });
        });
        return sendJson(res, 200, { revoked: true, jti: body.jti });
      }

      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const code = String(body.inviteCode || '').trim().toUpperCase();
        const pin = String(body.pin || '').trim();
        const state = store.getState();
        const invite = state.portalInvites.find((i) => i.inviteCode === code && i.status === 'ACTIVE');
        if (!invite || !verifySecretPin(pin, invite.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid invite code or PIN', code: 'PORTAL_AUTH_FAILED' });
        }
        if (invite.expiresAt && new Date(invite.expiresAt).getTime() < Date.now()) {
          return sendJson(res, 401, { error: 'Portal invite expired', code: 'INVITE_EXPIRED' });
        }
        const signed = signPortalToken(state, {
          inviteId: invite.id,
          inviteCode: invite.inviteCode,
          portalRole: invite.portalRole,
          organization: invite.organization,
          corridorId: invite.corridorId,
          tsaRegion: invite.tsaRegion,
        });
        store.mutate((s) => {
          appendAudit(s, {
            action: 'PORTAL_LOGIN_SUCCESS',
            actorId: invite.inviteCode,
            actorRole: invite.portalRole,
            regionScope: invite.tsaRegion,
            resourceType: 'portal',
            resourceId: invite.corridorId,
            summary: `External portal login by ${invite.organization} (${invite.portalRole})`,
          });
        });
        return sendJson(res, 200, {
          token: signed.token,
          jti: signed.payload.jti,
          portalRole: invite.portalRole,
          organization: invite.organization,
          corridorId: invite.corridorId,
        });
      }

      if (method === 'GET' && pathname === '/api/portal/dossier') {
        const { payload } = requirePortalAuth(req);
        const state = store.getState();
        const cor = state.corridors.find((c) => c.id === payload.corridorId);
        if (!cor) return sendJson(res, 404, { error: 'Assigned corridor not found', code: 'CORRIDOR_NOT_FOUND' });
        const gate = evaluateCorridorGate(state, cor.id);
        const controls = state.controls
          .filter((c) => c.corridorId === cor.id)
          .map((c) => ({ code: c.code, pillar: c.pillar, title: c.title, status: c.status, standardRef: c.standardRef }));
        const ccsSystems = state.ccsSystems
          .filter((s) => s.corridorId === cor.id)
          .map((s) => ({
            id: s.id,
            name: s.name,
            assetType: s.assetType,
            api1164ZoneId: s.api1164ZoneId,
            purdueLevel: s.purdueLevel,
            approvalStatus: s.approvalStatus,
            evaluation: evaluateCcsSystem(s),
          }));
        const assessments = state.assessments
          .filter((a) => a.corridorId === cor.id)
          .map((a) => ({
            id: a.id,
            stage: a.stage,
            title: a.title,
            annualCoveragePct: a.annualCoveragePct,
            status: a.status,
            evaluation: evaluateCapAssessment(a),
          }));
        return sendJson(res, 200, {
          portalRole: payload.portalRole,
          organization: payload.organization,
          corridor: {
            id: cor.id,
            name: cor.name,
            operatorName: cor.operatorName,
            phmsaOpid: cor.phmsaOpid,
            api1164ZoneId: cor.api1164ZoneId,
            tsaRegion: cor.tsaRegion,
            cfrPart: cor.cfrPart,
            complianceTier: cor.complianceTier,
            cipApprovedRef: cor.cipApprovedRef,
          },
          gate,
          controls,
          ccsSystems,
          assessments,
        });
      }

      if (method === 'POST' && pathname === '/api/portal/vendor-submission') {
        const { payload } = requirePortalAuth(req);
        const body = await readJsonBody(req);
        const created = store.mutate((state) => {
          const cor = state.corridors.find((c) => c.id === payload.corridorId);
          if (!cor) {
            const err = new Error('Assigned corridor not found');
            err.status = 404;
            err.code = 'CORRIDOR_NOT_FOUND';
            throw err;
          }
          const vnd = {
            id: randomId('vnd'),
            corridorId: cor.id,
            tsaRegion: cor.tsaRegion,
            vendorName: String(body.vendorName || payload.organization).trim(),
            productLine: String(body.productLine || 'Pipeline RTU/SCADA Telemetry Module').trim(),
            iec62443Certified: Boolean(body.iec62443Certified),
            signedFirmwarePolicy: Boolean(body.signedFirmwarePolicy),
            cisa24hAdvisorySla: Boolean(body.cisa24hAdvisorySla),
            status: 'PENDING_APPROVAL',
            submittedViaPortal: true,
            createdBy: `portal:${payload.inviteCode}`,
            createdAt: new Date().toISOString(),
          };
          state.scadaVendors.push(vnd);
          appendAudit(state, {
            action: 'PORTAL_VENDOR_SUBMITTED',
            actorId: `portal:${payload.inviteCode}`,
            actorRole: payload.portalRole,
            regionScope: cor.tsaRegion,
            resourceType: 'vendor',
            resourceId: vnd.id,
            summary: `External portal submitted SCADA vendor attestation for "${vnd.vendorName}"`,
          });
          return vnd;
        });
        return sendJson(res, 201, { vendor: created });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, 'webhooks:read');
        const hooks = (store.getState().webhooks || []).map((h) => ({
          id: h.id,
          name: h.name,
          url: h.url,
          events: h.events,
          active: h.active,
          createdAt: h.createdAt,
          rotatedAt: h.rotatedAt || null,
        }));
        return sendJson(res, 200, { webhooks: hooks });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, 'webhooks:write');
        const body = await readJsonBody(req);
        const hook = store.mutate((state) => {
          const h = createWebhook(state, body, { allowLoopback: allowLoopbackWebhooks });
          appendAudit(state, {
            action: 'WEBHOOK_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook',
            resourceId: h.id,
            summary: `Created webhook "${h.name}" -> ${h.url}`,
          });
          return h;
        });
        return sendJson(res, 201, { webhook: hook });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, 'webhooks:write');
        const whId = decodeURIComponent(whRotateMatch[1]);
        const body = await readJsonBody(req);
        const hook = store.mutate((state) => {
          const h = rotateWebhookSecret(state, whId, Number(body.graceSeconds || 86400));
          appendAudit(state, {
            action: 'WEBHOOK_SECRET_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook',
            resourceId: h.id,
            summary: `Rotated dual-secret HMAC signing key for webhook ${h.id}`,
          });
          return h;
        });
        return sendJson(res, 200, { webhook: hook });
      }

      if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
        requireAuth(req, 'webhooks:read');
        return sendJson(res, 200, { deliveries: store.getState().webhookDeliveries || [] });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(req, 'webhooks:write');
        const delId = decodeURIComponent(whReplayMatch[1]);
        const delivery = await replayDelivery(store.getState(), delId, {
          allowLoopback: allowLoopbackWebhooks,
        });
        store.mutate((state) => {
          appendAudit(state, {
            action: 'WEBHOOK_DELIVERY_REPLAYED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook_delivery',
            resourceId: delivery.id,
            summary: `Replayed webhook delivery ${delId} -> ${delivery.status}`,
          });
        });
        return sendJson(res, 200, { delivery });
      }

      // Ed25519 JWKS Key Rotation
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, 'keys:rotate');
        const next = store.mutate((state) => {
          const key = rotateSigningKey(state, actor);
          appendAudit(state, {
            action: 'ED25519_SIGNING_KEY_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'jwks',
            resourceId: key.kid,
            summary: `Rotated Ed25519 signing key to ${key.kid}`,
          });
          return key;
        });
        return sendJson(res, 200, {
          activeKid: next.kid,
          jwks: getJwksDocument(store.getState()),
        });
      }

      // CSV Exports (Raw UTF-8 BOM + OWASP Formula-Safe)
      if (method === 'GET' && pathname === '/api/exports/ccs.csv') {
        const actor = requireAuth(req, 'exports:read');
        const csv = exportCcsCsv(store.getState(), actor.regionScope || 'ALL');
        res.setHeader('Content-Disposition', 'attachment; filename="pipesecforge-ccs-matrix.csv"');
        return sendText(res, 200, csv, 'text/csv; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
        const actor = requireAuth(req, 'exports:read');
        const csv = exportIncidentsCsv(store.getState(), actor.regionScope || 'ALL');
        res.setHeader('Content-Disposition', 'attachment; filename="pipesecforge-cisa-incidents.csv"');
        return sendText(res, 200, csv, 'text/csv; charset=utf-8');
      }

      // SHA-256 Hash-Chained Audit Log
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, 'audit:read');
        const limit = Math.min(200, Math.max(1, Number(parsedUrl.searchParams.get('limit') || 100)));
        const entries = (store.getState().auditLog || [])
          .filter((e) => canAccessTsaRegion(actor, e.regionScope))
          .slice(-limit)
          .reverse();
        return sendJson(res, 200, { entries });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        requireAuth(req, 'audit:read');
        return sendJson(res, 200, verifyAuditChain(store.getState().auditLog || []));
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

  server.on('close', () => {
    sseHub.closeAll();
  });

  return { server, store, sseHub };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3113);
  const host = process.env.HOST || '127.0.0.1';
  const { server } = createPipeSecForgeServer();
  server.listen(port, host, () => {
    console.log(`PipeSecForge Studio listening on http://${host}:${port}`);
  });
}

module.exports = { createPipeSecForgeServer };
