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
  canAccessClassSociety,
} = require('./security');
const {
  validateImoNumber,
  validateMmsi,
  classifyVesselScope,
  buildDefaultE26Controls,
  evaluateCbsSystem,
  evaluateSeaTrialRecord,
  evaluateRemoteSessionOrPatch,
  evaluateMaritimeIncident,
} = require('./marsec-engine');
const {
  evaluateVesselGate,
  buildFleetOverview,
  runFleetRadar,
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
  buildClassSurveyBundle,
  exportCbsInventoryCsv,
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
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'"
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

function createMarSecForgeServer(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'marsecforge-state.json');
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

  function requireClassAccess(actor, classSociety) {
    if (!canAccessClassSociety(actor, classSociety)) {
      const err = new Error(
        `Actor class scope "${actor.classScope}" cannot access "${classSociety}" vessel resource`
      );
      err.status = 403;
      err.code = 'CLASS_SCOPE_DENIED';
      throw err;
    }
  }

  function requirePortalAuth(req) {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ')
      ? auth.slice(7).trim()
      : req.headers['x-portal-token'] || '';
    const result = verifyPortalToken(store.getState(), token);
    if (!result.valid) {
      const err = new Error(`External portal authentication failed: ${result.reason}`);
      err.status = 401;
      err.code = 'PORTAL_UNAUTHORIZED';
      throw err;
    }
    return result;
  }

  function findVesselOrThrow(vesselId, actor) {
    const vessel = (store.getState().vessels || []).find((v) => v.id === vesselId);
    if (!vessel) {
      const err = new Error(`Vessel "${vesselId}" not found`);
      err.status = 404;
      err.code = 'VESSEL_NOT_FOUND';
      throw err;
    }
    if (actor) requireClassAccess(actor, vessel.classSociety);
    return vessel;
  }

  function serveStatic(res, fileName) {
    const safeName = path.basename(fileName);
    const fullPath = path.join(PUBLIC_DIR, safeName);
    if (!fs.existsSync(fullPath)) {
      return sendJson(res, 404, { error: 'Static asset not found' });
    }
    const ext = path.extname(fullPath);
    const content = fs.readFileSync(fullPath);
    setSecurityHeaders(res);
    res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
    res.end(content);
    return undefined;
  }

  async function handleRequest(req, res) {
    const urlObj = new URL(req.url, 'http://localhost');
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // Static Studio UI, Portal & Widget
      if (method === 'GET' && pathname === '/') return serveStatic(res, 'index.html');
      if (method === 'GET' && pathname === '/portal') return serveStatic(res, 'portal.html');
      if (method === 'GET' && pathname === '/styles.css') return serveStatic(res, 'styles.css');
      if (method === 'GET' && pathname === '/app.js') return serveStatic(res, 'app.js');
      if (method === 'GET' && pathname === '/portal.js') return serveStatic(res, 'portal.js');
      if (method === 'GET' && pathname === '/widget.js') return serveStatic(res, 'widget.js');

      // Public Health, JWKS, and Zero-Leakage Posture Widget JSON
      if (method === 'GET' && pathname === '/health') {
        const st = store.getState();
        return sendJson(res, 200, {
          ok: true,
          product: 'MarSecForge',
          version: '1.0.0',
          standards: st.meta.standards,
          vesselsCount: (st.vessels || []).length,
          auditCount: (st.auditLog || []).length,
          ts: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwksDocument(store.getState()));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const st = store.getState();
        const overview = buildFleetOverview(st, { classScope: 'ALL' });
        return sendJson(res, 200, {
          product: 'MarSecForge',
          standards: ['IACS UR E26 Rev.1', 'IACS UR E27 Rev.1', 'IMO MSC-FAL.1/Circ.3', 'USCG 33 CFR 101'],
          totalVessels: overview.totalVessels,
          vesselsPassed: overview.vesselsPassed,
          vesselsBlocked: overview.vesselsBlocked,
          vesselsFrozen: overview.vesselsFrozen,
          totalCbsSystems: overview.totalCbsSystems,
          generatedAt: overview.generatedAt,
        });
      }

      // Live SSE Events Stream
      if (method === 'GET' && pathname === '/api/events') {
        const keyFromQuery = urlObj.searchParams.get('apiKey') || '';
        const apiKey = req.headers['x-api-key'] || keyFromQuery;
        const actor = authenticateActor(store.getState(), apiKey);
        if (!actor) return sendJson(res, 401, { error: 'Valid X-API-Key required for SSE' });
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, actor);
        return undefined;
      }

      // Overview
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, 'overview:read');
        return sendJson(res, 200, buildFleetOverview(store.getState(), actor));
      }

      // Vessels CRUD, Gate & Certification (MSVS1)
      if (method === 'GET' && pathname === '/api/vessels') {
        const actor = requireAuth(req, 'vessels:read');
        const st = store.getState();
        const vessels = (st.vessels || [])
          .filter((v) => canAccessClassSociety(actor, v.classSociety))
          .map((v) => ({
            ...v,
            gate: evaluateVesselGate(st, v.id),
          }));
        return sendJson(res, 200, { vessels });
      }

      if (method === 'POST' && pathname === '/api/vessels') {
        const actor = requireAuth(req, 'vessels:write');
        const body = await readJsonBody(req);
        const imo = validateImoNumber(body.imoNumber);
        if (!imo.valid) {
          return sendJson(res, 400, { error: imo.reason, code: 'INVALID_IMO_NUMBER' });
        }
        const mmsi = validateMmsi(body.mmsi);
        if (!mmsi.valid) {
          return sendJson(res, 400, { error: mmsi.reason, code: 'INVALID_MMSI' });
        }
        const scope = classifyVesselScope(body);
        requireClassAccess(actor, scope.classSociety);

        const vessel = store.mutate((st) => {
          const dup = (st.vessels || []).find((v) => v.imoNumber === imo.normalized);
          if (dup) {
            const err = new Error(`Vessel with ${imo.normalized} already registered`);
            err.status = 409;
            err.code = 'DUPLICATE_IMO';
            throw err;
          }
          const rec = {
            id: body.id || randomId('vsl'),
            name: String(body.name || 'Unnamed Vessel').trim(),
            hullNumber: String(body.hullNumber || 'YARD-TBD').trim(),
            shipyard: String(body.shipyard || 'Shipyard TBD').trim(),
            imoNumber: imo.normalized,
            mmsi: mmsi.normalized,
            ...scope,
            certificate: null,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.vessels.push(rec);
          const initialControlStatus = body.initialControlStatus === 'VERIFIED' ? 'VERIFIED' : 'IN_PROGRESS';
          st.controls.push(...buildDefaultE26Controls(rec.id, rec.classSociety, initialControlStatus));
          appendAudit(st, {
            action: 'VESSEL_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: rec.classSociety,
            resourceType: 'vessel',
            resourceId: rec.id,
            summary: `Registered ${rec.name} (${rec.imoNumber}, ${rec.classSociety}) as ${rec.complianceTier}`,
          });
          return rec;
        });

        sseHub.broadcast('vessel.registered', { vesselId: vessel.id, imoNumber: vessel.imoNumber }, vessel.classSociety);
        await emitWebhookEvent(store.getState(), 'vessel.registered', { vesselId: vessel.id, imoNumber: vessel.imoNumber }, { allowLoopback: allowLoopbackWebhooks });
        store.save();
        return sendJson(res, 201, { vessel, gate: evaluateVesselGate(store.getState(), vessel.id) });
      }

      const vesselGateMatch = pathname.match(/^\/api\/vessels\/([^/]+)\/gate$/);
      if (method === 'GET' && vesselGateMatch) {
        const actor = requireAuth(req, 'vessels:read');
        const vesselId = decodeURIComponent(vesselGateMatch[1]);
        findVesselOrThrow(vesselId, actor);
        return sendJson(res, 200, evaluateVesselGate(store.getState(), vesselId));
      }

      const vesselCertMatch = pathname.match(/^\/api\/vessels\/([^/]+)\/certify$/);
      if (method === 'POST' && vesselCertMatch) {
        const actor = requireAuth(req, 'vessels:certify');
        const vesselId = decodeURIComponent(vesselCertMatch[1]);
        const body = await readJsonBody(req);
        const vessel = findVesselOrThrow(vesselId, actor);
        const sigMeta = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'E26_VESSEL_CLASS_READINESS_APPROVED',
        ]);
        const gate = evaluateVesselGate(store.getState(), vesselId);
        if (gate.decision !== 'PASS') {
          return sendJson(res, 409, {
            error: `Cannot issue MSVS1 readiness certificate while vessel gate is ${gate.decision}`,
            code: 'VESSEL_GATE_NOT_PASSED',
            blockers: gate.blockers,
          });
        }
        const cert = store.mutate((st) => {
          const v = st.vessels.find((x) => x.id === vesselId);
          const signed = signCertificate(st, 'MSVS1', {
            vesselId: v.id,
            vesselName: v.name,
            imoNumber: v.imoNumber,
            mmsi: v.mmsi,
            classSociety: v.classSociety,
            complianceTier: v.complianceTier,
            controlScorePct: gate.controlScorePct,
            signature: sigMeta,
          });
          v.certificate = signed.token;
          v.certifiedAt = sigMeta.signedAt;
          appendAudit(st, {
            action: 'VESSEL_CERTIFIED_MSVS1',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: v.classSociety,
            resourceType: 'vessel',
            resourceId: v.id,
            summary: `Issued Ed25519 MSVS1 IACS UR E26 Class Readiness Certificate for ${v.name} (${v.imoNumber})`,
          });
          return signed;
        });
        sseHub.broadcast('vessel.certified', { vesselId: vessel.id, kid: cert.kid }, vessel.classSociety);
        return sendJson(res, 200, { certificate: cert.token, kid: cert.kid, payload: cert.payload });
      }

      const surveyPackMatch = pathname.match(/^\/api\/vessels\/([^/]+)\/survey-pack$/);
      if (method === 'GET' && surveyPackMatch) {
        const actor = requireAuth(req, 'exports:read');
        const vesselId = decodeURIComponent(surveyPackMatch[1]);
        findVesselOrThrow(vesselId, actor);
        return sendJson(res, 200, buildClassSurveyBundle(store.getState(), vesselId));
      }

      // IACS UR E26 Controls
      if (method === 'GET' && pathname === '/api/controls') {
        const actor = requireAuth(req, 'controls:read');
        const vesselId = urlObj.searchParams.get('vesselId');
        const list = (store.getState().controls || []).filter(
          (c) =>
            canAccessClassSociety(actor, c.classSociety) &&
            (!vesselId || c.vesselId === vesselId)
        );
        return sendJson(res, 200, { controls: list });
      }

      const controlPatchMatch = pathname.match(/^\/api\/controls\/([^/]+)$/);
      if (method === 'PATCH' && controlPatchMatch) {
        const actor = requireAuth(req, 'controls:write');
        const controlId = decodeURIComponent(controlPatchMatch[1]);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => {
          const ctrl = (st.controls || []).find((c) => c.id === controlId);
          if (!ctrl) {
            const err = new Error(`Control "${controlId}" not found`);
            err.status = 404;
            err.code = 'CONTROL_NOT_FOUND';
            throw err;
          }
          requireClassAccess(actor, ctrl.classSociety);
          if (body.status) ctrl.status = String(body.status).toUpperCase();
          if (body.evidenceSummary !== undefined) ctrl.evidenceSummary = String(body.evidenceSummary);
          ctrl.updatedAt = new Date().toISOString();
          ctrl.updatedBy = actor.id;
          appendAudit(st, {
            action: 'E26_CONTROL_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: ctrl.classSociety,
            resourceType: 'control',
            resourceId: ctrl.id,
            summary: `Updated ${ctrl.code} on ${ctrl.vesselId} -> ${ctrl.status}`,
          });
          return ctrl;
        });
        return sendJson(res, 200, { control: updated });
      }

      // IACS UR E27 CBS Equipment Registry & Approval (MSCB1)
      if (method === 'GET' && pathname === '/api/cbs') {
        const actor = requireAuth(req, 'cbs:read');
        const vesselId = urlObj.searchParams.get('vesselId');
        const list = (store.getState().cbsSystems || [])
          .filter(
            (s) =>
              canAccessClassSociety(actor, s.classSociety) &&
              (!vesselId || s.vesselId === vesselId)
          )
          .map((s) => ({ ...s, evaluation: evaluateCbsSystem(s) }));
        return sendJson(res, 200, { cbsSystems: list });
      }

      if (method === 'POST' && pathname === '/api/cbs') {
        const actor = requireAuth(req, 'cbs:write');
        const body = await readJsonBody(req);
        const vessel = findVesselOrThrow(body.vesselId, actor);
        const rec = store.mutate((st) => {
          const cbs = {
            id: body.id || randomId('cbs'),
            vesselId: vessel.id,
            classSociety: vessel.classSociety,
            name: String(body.name || 'Shipboard CBS Equipment').trim(),
            systemCategory: String(body.systemCategory || 'NAVIGATION_ECDIS').toUpperCase(),
            oemVendor: String(body.oemVendor || 'Marine OEM').trim(),
            firmwareVersion: String(body.firmwareVersion || 'v1.0.0').trim(),
            firmwareSha256: String(body.firmwareSha256 || '').trim(),
            untrustedNetworkConnected: Boolean(body.untrustedNetworkConnected),
            capabilitiesImplemented: Number(body.capabilitiesImplemented || 0),
            usbHardened: Boolean(body.usbHardened),
            sbomAttached: Boolean(body.sbomAttached),
            oemHardeningGuideAttached: Boolean(body.oemHardeningGuideAttached),
            e27ApprovalStatus: String(body.e27ApprovalStatus || 'PENDING_SURVEY').toUpperCase(),
            certificate: null,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.cbsSystems.push(cbs);
          appendAudit(st, {
            action: 'E27_CBS_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: vessel.classSociety,
            resourceType: 'cbs',
            resourceId: cbs.id,
            summary: `Registered UR E27 CBS "${cbs.name}" on ${vessel.name}`,
          });
          return cbs;
        });
        return sendJson(res, 201, { cbs: rec, evaluation: evaluateCbsSystem(rec) });
      }

      const cbsApproveMatch = pathname.match(/^\/api\/cbs\/([^/]+)\/approve$/);
      if (method === 'POST' && cbsApproveMatch) {
        const actor = requireAuth(req, 'cbs:approve');
        const cbsId = decodeURIComponent(cbsApproveMatch[1]);
        const body = await readJsonBody(req);
        const sigMeta = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'E27_CBS_EQUIPMENT_APPROVED',
        ]);
        const result = store.mutate((st) => {
          const cbs = (st.cbsSystems || []).find((s) => s.id === cbsId);
          if (!cbs) {
            const err = new Error(`CBS "${cbsId}" not found`);
            err.status = 404;
            err.code = 'CBS_NOT_FOUND';
            throw err;
          }
          requireClassAccess(actor, cbs.classSociety);
          if (body.capabilitiesImplemented !== undefined) {
            cbs.capabilitiesImplemented = Number(body.capabilitiesImplemented);
          }
          if (body.usbHardened !== undefined) cbs.usbHardened = Boolean(body.usbHardened);
          if (body.oemHardeningGuideAttached !== undefined) {
            cbs.oemHardeningGuideAttached = Boolean(body.oemHardeningGuideAttached);
          }
          if (body.firmwareSha256) cbs.firmwareSha256 = String(body.firmwareSha256).trim();
          const targetStatus =
            body.e27ApprovalStatus === 'CASE_BY_CASE_APPROVED'
              ? 'CASE_BY_CASE_APPROVED'
              : 'TYPE_APPROVED';
          const candidate = { ...cbs, e27ApprovalStatus: targetStatus };
          const ev = evaluateCbsSystem(candidate);
          if (!ev.compliant) {
            const err = new Error(`Cannot approve UR E27 CBS: ${ev.blockers.join('; ')}`);
            err.status = 400;
            err.code = 'E27_REQUIREMENTS_UNMET';
            throw err;
          }
          cbs.e27ApprovalStatus = targetStatus;
          cbs.approvedBy = actor.id;
          cbs.approvedAt = sigMeta.signedAt;
          const cert = signCertificate(st, 'MSCB1', {
            cbsId: cbs.id,
            vesselId: cbs.vesselId,
            e27ApprovalStatus: cbs.e27ApprovalStatus,
            capabilitiesImplemented: cbs.capabilitiesImplemented,
            requiredCapabilities: ev.requiredCapabilities,
            firmwareSha256: cbs.firmwareSha256,
            signature: sigMeta,
          });
          cbs.certificate = cert.token;
          appendAudit(st, {
            action: 'E27_CBS_APPROVED_MSCB1',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: cbs.classSociety,
            resourceType: 'cbs',
            resourceId: cbs.id,
            summary: `Approved UR E27 CBS "${cbs.name}" (${targetStatus}) with MSCB1 certificate`,
          });
          return { cbs, evaluation: ev, certificate: cert.token, kid: cert.kid };
        });
        sseHub.broadcast('cbs.approved', { cbsId: result.cbs.id }, result.cbs.classSociety);
        return sendJson(res, 200, result);
      }

      // Shipyard FAT / HAT / Sea-Trial Release Gate (MSST1)
      if (method === 'GET' && pathname === '/api/trials') {
        const actor = requireAuth(req, 'trials:read');
        const vesselId = urlObj.searchParams.get('vesselId');
        const list = (store.getState().seaTrials || [])
          .filter(
            (t) =>
              canAccessClassSociety(actor, t.classSociety) &&
              (!vesselId || t.vesselId === vesselId)
          )
          .map((t) => ({ ...t, evaluation: evaluateSeaTrialRecord(t) }));
        return sendJson(res, 200, { seaTrials: list });
      }

      if (method === 'POST' && pathname === '/api/trials') {
        const actor = requireAuth(req, 'trials:write');
        const body = await readJsonBody(req);
        const vessel = findVesselOrThrow(body.vesselId, actor);
        const trial = store.mutate((st) => {
          const rec = {
            id: body.id || randomId('trl'),
            vesselId: vessel.id,
            classSociety: vessel.classSociety,
            stage: String(body.stage || 'SEA_TRIAL').toUpperCase(),
            title: String(body.title || `${vessel.name} Commissioning Verification`).trim(),
            criticalFindingsCount: Number(body.criticalFindingsCount || 0),
            highFindingsCount: Number(body.highFindingsCount || 0),
            manualFallbackVerified: Boolean(body.manualFallbackVerified),
            networkSegmentationTested: Boolean(body.networkSegmentationTested),
            goldenBackupRestored: Boolean(body.goldenBackupRestored),
            configBaselineSha256: String(body.configBaselineSha256 || '').trim(),
            status: 'PENDING_APPROVAL',
            approvedBy: null,
            approvedAt: null,
            certificate: null,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.seaTrials.push(rec);
          appendAudit(st, {
            action: 'SEATRIAL_SUBMITTED',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: vessel.classSociety,
            resourceType: 'sea_trial',
            resourceId: rec.id,
            summary: `Submitted ${rec.stage} record "${rec.title}" for ${vessel.name}`,
          });
          return rec;
        });
        return sendJson(res, 201, { seaTrial: trial, evaluation: evaluateSeaTrialRecord(trial) });
      }

      const trialApproveMatch = pathname.match(/^\/api\/trials\/([^/]+)\/approve$/);
      if (method === 'POST' && trialApproveMatch) {
        const actor = requireAuth(req, 'trials:approve');
        const trialId = decodeURIComponent(trialApproveMatch[1]);
        const body = await readJsonBody(req);
        const sigMeta = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'E26_SHIPYARD_SEATRIAL_RELEASED',
        ]);
        const result = store.mutate((st) => {
          const tr = (st.seaTrials || []).find((t) => t.id === trialId);
          if (!tr) {
            const err = new Error(`Sea-Trial record "${trialId}" not found`);
            err.status = 404;
            err.code = 'TRIAL_NOT_FOUND';
            throw err;
          }
          requireClassAccess(actor, tr.classSociety);
          if (body.criticalFindingsCount !== undefined) {
            tr.criticalFindingsCount = Number(body.criticalFindingsCount);
          }
          if (body.manualFallbackVerified !== undefined) {
            tr.manualFallbackVerified = Boolean(body.manualFallbackVerified);
          }
          if (body.networkSegmentationTested !== undefined) {
            tr.networkSegmentationTested = Boolean(body.networkSegmentationTested);
          }
          if (body.goldenBackupRestored !== undefined) {
            tr.goldenBackupRestored = Boolean(body.goldenBackupRestored);
          }
          if (body.configBaselineSha256) {
            tr.configBaselineSha256 = String(body.configBaselineSha256).trim();
          }
          const candidate = { ...tr, status: 'APPROVED' };
          const ev = evaluateSeaTrialRecord(candidate);
          if (!ev.ready) {
            const err = new Error(`Cannot release ${tr.stage}: ${ev.blockers.join('; ')}`);
            err.status = 400;
            err.code = 'SEATRIAL_REQUIREMENTS_UNMET';
            throw err;
          }
          tr.status = 'APPROVED';
          tr.approvedBy = actor.id;
          tr.approvedAt = sigMeta.signedAt;
          const cert = signCertificate(st, 'MSST1', {
            trialId: tr.id,
            vesselId: tr.vesselId,
            stage: tr.stage,
            configBaselineSha256: tr.configBaselineSha256,
            signature: sigMeta,
          });
          tr.certificate = cert.token;
          appendAudit(st, {
            action: 'SEATRIAL_APPROVED_MSST1',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: tr.classSociety,
            resourceType: 'sea_trial',
            resourceId: tr.id,
            summary: `Released ${tr.stage} "${tr.title}" with Ed25519 MSST1 certificate`,
          });
          return { seaTrial: tr, evaluation: ev, certificate: cert.token, kid: cert.kid };
        });
        sseHub.broadcast('trial.approved', { trialId: result.seaTrial.id }, result.seaTrial.classSociety);
        return sendJson(res, 200, result);
      }

      // OEM Remote Maintenance Sessions & Shipboard OT Patches (MSRM1)
      if (method === 'GET' && pathname === '/api/remotes') {
        const actor = requireAuth(req, 'remotes:read');
        const list = (store.getState().remoteSessions || [])
          .filter((r) => canAccessClassSociety(actor, r.classSociety))
          .map((r) => ({ ...r, evaluation: evaluateRemoteSessionOrPatch(r) }));
        return sendJson(res, 200, { remoteSessions: list });
      }

      if (method === 'POST' && pathname === '/api/remotes') {
        const actor = requireAuth(req, 'remotes:write');
        const body = await readJsonBody(req);
        const vessel = findVesselOrThrow(body.vesselId, actor);
        const rec = store.mutate((st) => {
          const kind = String(body.kind || 'REMOTE_SESSION').toUpperCase();
          const item = {
            id: body.id || randomId('rm'),
            vesselId: vessel.id,
            classSociety: vessel.classSociety,
            kind,
            oemVendor: String(body.oemVendor || 'Marine OEM').trim(),
            targetCbsId: body.targetCbsId || null,
            purpose: String(body.purpose || body.summary || 'Shipboard OT Maintenance').trim(),
            masterAuthorized: Boolean(body.masterAuthorized),
            killSwitchArmed: Boolean(body.killSwitchArmed),
            expiresAt: body.expiresAt || new Date(Date.now() + 4 * 3600 * 1000).toISOString(),
            cveId: body.cveId || null,
            severity: body.severity ? String(body.severity).toUpperCase() : 'HIGH',
            detectedAt: body.detectedAt || new Date().toISOString(),
            dueAt: body.dueAt || null,
            compensatingControls: body.compensatingControls || null,
            status: String(body.status || 'PENDING_APPROVAL').toUpperCase(),
            certificate: null,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.remoteSessions.push(item);
          appendAudit(st, {
            action: 'REMOTE_OR_PATCH_LOGGED',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: vessel.classSociety,
            resourceType: 'remote_session',
            resourceId: item.id,
            summary: `Logged ${kind} "${item.id}" on ${vessel.name}`,
          });
          return item;
        });
        return sendJson(res, 201, { record: rec, evaluation: evaluateRemoteSessionOrPatch(rec) });
      }

      const remoteApproveMatch = pathname.match(/^\/api\/remotes\/([^/]+)\/approve$/);
      if (method === 'POST' && remoteApproveMatch) {
        const actor = requireAuth(req, 'remotes:approve');
        const recordId = decodeURIComponent(remoteApproveMatch[1]);
        const body = await readJsonBody(req);
        const sigMeta = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'E26_REMOTE_MAINTENANCE_APPROVED',
        ]);
        const result = store.mutate((st) => {
          const item = (st.remoteSessions || []).find((r) => r.id === recordId);
          if (!item) {
            const err = new Error(`Remote/Patch record "${recordId}" not found`);
            err.status = 404;
            err.code = 'REMOTE_NOT_FOUND';
            throw err;
          }
          requireClassAccess(actor, item.classSociety);
          if (body.masterAuthorized !== undefined) item.masterAuthorized = Boolean(body.masterAuthorized);
          if (body.killSwitchArmed !== undefined) item.killSwitchArmed = Boolean(body.killSwitchArmed);
          if (body.compensatingControls !== undefined) {
            item.compensatingControls = String(body.compensatingControls);
          }
          item.status =
            item.kind === 'OT_PATCH'
              ? String(body.status || 'MITIGATED').toUpperCase()
              : String(body.status || 'CLOSED').toUpperCase();
          const ev = evaluateRemoteSessionOrPatch(item);
          if (!ev.compliant) {
            const err = new Error(`Cannot approve record: ${ev.blockers.join('; ')}`);
            err.status = 400;
            err.code = 'REMOTE_REQUIREMENTS_UNMET';
            throw err;
          }
          const cert = signCertificate(st, 'MSRM1', {
            recordId: item.id,
            vesselId: item.vesselId,
            kind: item.kind,
            status: item.status,
            signature: sigMeta,
          });
          item.certificate = cert.token;
          item.approvedBy = actor.id;
          item.approvedAt = sigMeta.signedAt;
          appendAudit(st, {
            action: 'REMOTE_OR_PATCH_APPROVED_MSRM1',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: item.classSociety,
            resourceType: 'remote_session',
            resourceId: item.id,
            summary: `Approved ${item.kind} "${item.id}" (${item.status}) with MSRM1 certificate`,
          });
          return { record: item, evaluation: ev, certificate: cert.token, kid: cert.kid };
        });
        return sendJson(res, 200, result);
      }

      // 24h Flag-State / USCG Cyber Incidents (MSIN1)
      if (method === 'GET' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:read');
        const list = (store.getState().incidents || [])
          .filter((i) => canAccessClassSociety(actor, i.classSociety))
          .map((i) => ({ ...i, evaluation: evaluateMaritimeIncident(i) }));
        return sendJson(res, 200, { incidents: list });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:write');
        const body = await readJsonBody(req);
        const vessel = findVesselOrThrow(body.vesselId, actor);
        const inc = store.mutate((st) => {
          const rec = {
            id: body.id || randomId('inc'),
            vesselId: vessel.id,
            classSociety: vessel.classSociety,
            category: String(body.category || 'GPS_GNSS_SPOOFING').toUpperCase(),
            severity: String(body.severity || 'HIGH').toUpperCase(),
            status: 'OPEN',
            detectedAt: body.detectedAt || new Date().toISOString(),
            flagStateNotifiedAt: body.flagStateNotifiedAt || null,
            classSocietyNotifiedAt: body.classSocietyNotifiedAt || null,
            safetyOfNavigationImpacted: Boolean(body.safetyOfNavigationImpacted),
            manualFallbackActivated: Boolean(body.manualFallbackActivated),
            summary: String(body.summary || 'Shipboard OT cyber incident reported').trim(),
            certificate: null,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.incidents.push(rec);
          appendAudit(st, {
            action: 'MARITIME_INCIDENT_OPENED',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: vessel.classSociety,
            resourceType: 'incident',
            resourceId: rec.id,
            summary: `Opened ${rec.severity} maritime incident (${rec.category}) on ${vessel.name}`,
          });
          return rec;
        });
        sseHub.broadcast('incident.opened', { incidentId: inc.id, vesselId: vessel.id }, vessel.classSociety);
        await emitWebhookEvent(store.getState(), 'incident.opened', { incidentId: inc.id, vesselId: vessel.id }, { allowLoopback: allowLoopbackWebhooks });
        store.save();
        return sendJson(res, 201, { incident: inc, evaluation: evaluateMaritimeIncident(inc) });
      }

      const incNotifyMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/notify$/);
      if (method === 'POST' && incNotifyMatch) {
        const actor = requireAuth(req, 'incidents:write');
        const incId = decodeURIComponent(incNotifyMatch[1]);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => {
          const inc = (st.incidents || []).find((i) => i.id === incId);
          if (!inc) {
            const err = new Error(`Incident "${incId}" not found`);
            err.status = 404;
            err.code = 'INCIDENT_NOT_FOUND';
            throw err;
          }
          requireClassAccess(actor, inc.classSociety);
          const nowIso = new Date().toISOString();
          if (body.flagStateNotified !== false) inc.flagStateNotifiedAt = inc.flagStateNotifiedAt || nowIso;
          if (body.classSocietyNotified) inc.classSocietyNotifiedAt = inc.classSocietyNotifiedAt || nowIso;
          if (body.manualFallbackActivated !== undefined) {
            inc.manualFallbackActivated = Boolean(body.manualFallbackActivated);
          }
          appendAudit(st, {
            action: 'MARITIME_INCIDENT_AUTHORITIES_NOTIFIED',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: inc.classSociety,
            resourceType: 'incident',
            resourceId: inc.id,
            summary: `Recorded Flag-State/USCG & Class Society notification for ${inc.id}`,
          });
          return inc;
        });
        return sendJson(res, 200, { incident: updated, evaluation: evaluateMaritimeIncident(updated) });
      }

      const incCloseMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/);
      if (method === 'POST' && incCloseMatch) {
        const actor = requireAuth(req, 'incidents:close');
        const incId = decodeURIComponent(incCloseMatch[1]);
        const body = await readJsonBody(req);
        const sigMeta = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'IMO_USCG_INCIDENT_CLOSED',
        ]);
        const result = store.mutate((st) => {
          const inc = (st.incidents || []).find((i) => i.id === incId);
          if (!inc) {
            const err = new Error(`Incident "${incId}" not found`);
            err.status = 404;
            err.code = 'INCIDENT_NOT_FOUND';
            throw err;
          }
          requireClassAccess(actor, inc.classSociety);
          const nowIso = new Date().toISOString();
          if (!inc.flagStateNotifiedAt) inc.flagStateNotifiedAt = nowIso;
          if (!inc.classSocietyNotifiedAt) inc.classSocietyNotifiedAt = nowIso;
          inc.status = 'CLOSED';
          inc.closedAt = nowIso;
          inc.closedBy = actor.id;
          inc.rootCause = String(body.rootCause || 'Forensic containment and clean restoration verified');
          const cert = signCertificate(st, 'MSIN1', {
            incidentId: inc.id,
            vesselId: inc.vesselId,
            category: inc.category,
            flagStateNotifiedAt: inc.flagStateNotifiedAt,
            classSocietyNotifiedAt: inc.classSocietyNotifiedAt,
            signature: sigMeta,
          });
          inc.certificate = cert.token;
          appendAudit(st, {
            action: 'MARITIME_INCIDENT_CLOSED_MSIN1',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: inc.classSociety,
            resourceType: 'incident',
            resourceId: inc.id,
            summary: `Closed maritime incident "${inc.id}" with Ed25519 MSIN1 certificate`,
          });
          return { incident: inc, certificate: cert.token, kid: cert.kid };
        });
        return sendJson(res, 200, result);
      }

      // Marine OEM Supply-Chain Gate (MSOE1)
      if (method === 'GET' && pathname === '/api/oems') {
        const actor = requireAuth(req, 'oems:read');
        const list = (store.getState().oemVendors || []).filter((o) =>
          canAccessClassSociety(actor, o.classSociety)
        );
        return sendJson(res, 200, { oemVendors: list });
      }

      if (method === 'POST' && pathname === '/api/oems') {
        const actor = requireAuth(req, 'oems:write');
        const body = await readJsonBody(req);
        const vessel = findVesselOrThrow(body.vesselId, actor);
        const oem = store.mutate((st) => {
          const rec = {
            id: body.id || randomId('oem'),
            vesselId: vessel.id,
            classSociety: vessel.classSociety,
            vendorName: String(body.vendorName || 'Marine OT OEM').trim(),
            e27TypeApprovalRef: String(body.e27TypeApprovalRef || 'PENDING').trim(),
            signedFirmwarePolicy: Boolean(body.signedFirmwarePolicy),
            psirt72hSla: Boolean(body.psirt72hSla),
            jumpHostMfaEnforced: Boolean(body.jumpHostMfaEnforced),
            status: 'PENDING_REVIEW',
            approvedBy: null,
            approvedAt: null,
            certificate: null,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.oemVendors.push(rec);
          appendAudit(st, {
            action: 'MARINE_OEM_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: vessel.classSociety,
            resourceType: 'oem_vendor',
            resourceId: rec.id,
            summary: `Registered Marine OEM "${rec.vendorName}" for ${vessel.name}`,
          });
          return rec;
        });
        return sendJson(res, 201, { oemVendor: oem });
      }

      const oemApproveMatch = pathname.match(/^\/api\/oems\/([^/]+)\/approve$/);
      if (method === 'POST' && oemApproveMatch) {
        const actor = requireAuth(req, 'oems:approve');
        const oemId = decodeURIComponent(oemApproveMatch[1]);
        const body = await readJsonBody(req);
        const sigMeta = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'E27_MARINE_OEM_APPROVED',
        ]);
        const result = store.mutate((st) => {
          const oem = (st.oemVendors || []).find((o) => o.id === oemId);
          if (!oem) {
            const err = new Error(`Marine OEM "${oemId}" not found`);
            err.status = 404;
            err.code = 'OEM_NOT_FOUND';
            throw err;
          }
          requireClassAccess(actor, oem.classSociety);
          if (body.e27TypeApprovalRef) oem.e27TypeApprovalRef = String(body.e27TypeApprovalRef);
          if (body.signedFirmwarePolicy !== undefined) {
            oem.signedFirmwarePolicy = Boolean(body.signedFirmwarePolicy);
          }
          if (body.psirt72hSla !== undefined) oem.psirt72hSla = Boolean(body.psirt72hSla);
          if (body.jumpHostMfaEnforced !== undefined) {
            oem.jumpHostMfaEnforced = Boolean(body.jumpHostMfaEnforced);
          }
          oem.status = 'APPROVED';
          oem.approvedBy = actor.id;
          oem.approvedAt = sigMeta.signedAt;
          const cert = signCertificate(st, 'MSOE1', {
            oemId: oem.id,
            vesselId: oem.vesselId,
            vendorName: oem.vendorName,
            e27TypeApprovalRef: oem.e27TypeApprovalRef,
            signature: sigMeta,
          });
          oem.certificate = cert.token;
          appendAudit(st, {
            action: 'MARINE_OEM_APPROVED_MSOE1',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: oem.classSociety,
            resourceType: 'oem_vendor',
            resourceId: oem.id,
            summary: `Approved Marine OEM "${oem.vendorName}" with Ed25519 MSOE1 certificate`,
          });
          return { oemVendor: oem, certificate: cert.token, kid: cert.kid };
        });
        return sendJson(res, 200, result);
      }

      // Class Condition-of-Class (CoC) Dispensations / Waivers (MSWA1)
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:read');
        const list = (store.getState().waivers || []).filter((w) =>
          canAccessClassSociety(actor, w.classSociety)
        );
        return sendJson(res, 200, { waivers: list });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:write');
        const body = await readJsonBody(req);
        const vessel = findVesselOrThrow(body.vesselId, actor);
        if (!body.waivedRef || !body.compensatingControls) {
          return sendJson(res, 400, {
            error: 'waivedRef and compensatingControls are required for a Class CoC dispensation',
            code: 'INVALID_WAIVER',
          });
        }
        const waiver = store.mutate((st) => {
          const rec = {
            id: body.id || randomId('coc'),
            vesselId: vessel.id,
            classSociety: vessel.classSociety,
            waivedRef: String(body.waivedRef).trim().toUpperCase(),
            reason: String(body.reason || 'Dry-dock retrofit scheduled').trim(),
            compensatingControls: String(body.compensatingControls).trim(),
            expiresAt: body.expiresAt || new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString(),
            status: 'PENDING_APPROVAL',
            approvedBy: null,
            approvedAt: null,
            certificate: null,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.waivers.push(rec);
          appendAudit(st, {
            action: 'COC_DISPENSATION_REQUESTED',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: vessel.classSociety,
            resourceType: 'waiver',
            resourceId: rec.id,
            summary: `Requested Class CoC dispensation for ${rec.waivedRef} on ${vessel.name}`,
          });
          return rec;
        });
        return sendJson(res, 201, { waiver });
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        const actor = requireAuth(req, 'waivers:approve');
        const waiverId = decodeURIComponent(waiverApproveMatch[1]);
        const body = await readJsonBody(req);
        const sigMeta = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'CLASS_COC_DISPENSATION_APPROVED',
        ]);
        const result = store.mutate((st) => {
          const w = (st.waivers || []).find((x) => x.id === waiverId);
          if (!w) {
            const err = new Error(`Waiver "${waiverId}" not found`);
            err.status = 404;
            err.code = 'WAIVER_NOT_FOUND';
            throw err;
          }
          requireClassAccess(actor, w.classSociety);
          w.status = 'APPROVED';
          w.approvedBy = actor.id;
          w.approvedAt = sigMeta.signedAt;
          const cert = signCertificate(st, 'MSWA1', {
            waiverId: w.id,
            vesselId: w.vesselId,
            waivedRef: w.waivedRef,
            expiresAt: w.expiresAt,
            compensatingControls: w.compensatingControls,
            signature: sigMeta,
          });
          w.certificate = cert.token;
          appendAudit(st, {
            action: 'COC_DISPENSATION_APPROVED_MSWA1',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: w.classSociety,
            resourceType: 'waiver',
            resourceId: w.id,
            summary: `Approved Class CoC dispensation "${w.id}" for ${w.waivedRef} with MSWA1 certificate`,
          });
          return { waiver: w, certificate: cert.token, kid: cert.kid };
        });
        return sendJson(res, 200, result);
      }

      // Governance Sailing / Shipyard Delivery Freeze
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, 'governance:freeze');
        const body = await readJsonBody(req);
        const vesselId = body.vesselId || 'ALL';
        const classScope = vesselId === 'ALL' ? 'ALL' : findVesselOrThrow(vesselId, actor).classSociety;
        const active = body.active !== false;
        const freeze = store.mutate((st) => {
          if (!Array.isArray(st.freezes)) st.freezes = [];
          for (const f of st.freezes) {
            if (f.vesselId === vesselId && f.active) {
              f.active = false;
              f.liftedAt = new Date().toISOString();
              f.liftedBy = actor.id;
            }
          }
          let rec = null;
          if (active) {
            rec = {
              id: randomId('frz'),
              vesselId,
              classSociety: classScope,
              reason: String(body.reason || 'Emergency Port State Control / CSO Sailing Freeze').trim(),
              active: true,
              createdBy: actor.id,
              createdAt: new Date().toISOString(),
            };
            st.freezes.unshift(rec);
          }
          appendAudit(st, {
            action: active ? 'VESSEL_SAILING_FROZEN' : 'VESSEL_SAILING_UNFROZEN',
            actorId: actor.id,
            actorRole: actor.role,
            classScope,
            resourceType: 'governance_freeze',
            resourceId: vesselId,
            summary: active
              ? `Activated sailing/delivery freeze on ${vesselId}: ${rec.reason}`
              : `Lifted sailing/delivery freeze on ${vesselId}`,
          });
          return rec || { vesselId, active: false };
        });
        sseHub.broadcast('governance.freeze', freeze, classScope);
        return sendJson(res, 200, { freeze });
      }

      // Proactive Fleet Maritime Cyber Posture Radar (MSPR1)
      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, 'radar:run');
        const report = store.mutate((st) => {
          const r = runFleetRadar(st, actor);
          appendAudit(st, {
            action: 'FLEET_POSTURE_RADAR_MSPR1',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: actor.classScope || 'ALL',
            resourceType: 'radar',
            resourceId: r.kid,
            summary: `Executed Fleet Maritime Cyber Radar: ${r.vesselsPassed}/${r.totalVessels} PASS, ${r.alertsCount} alerts, exposure ${r.totalExposureFormatted}`,
          });
          return r;
        });
        sseHub.broadcast('radar.completed', { alertsCount: report.alertsCount, totalExposureFormatted: report.totalExposureFormatted }, actor.classScope || 'ALL');
        return sendJson(res, 200, report);
      }

      // 15-Year AES-256-GCM Class-Survey Evidence Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:read');
        const records = ((store.getState().vault && store.getState().vault.records) || [])
          .filter((r) => canAccessClassSociety(actor, r.classSociety))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, {
          activeKekId: store.getState().vault ? store.getState().vault.activeKekId : null,
          records,
        });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:write');
        const body = await readJsonBody(req);
        const vessel = body.vesselId && body.vesselId !== 'global' ? findVesselOrThrow(body.vesselId, actor) : null;
        const meta = store.mutate((st) => {
          const rec = storeVaultDocument(
            st,
            {
              ...body,
              classSociety: vessel ? vessel.classSociety : body.classSociety || 'DNV',
            },
            actor
          );
          appendAudit(st, {
            action: 'VAULT_EVIDENCE_STORED',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: rec.classSociety,
            resourceType: 'vault',
            resourceId: rec.id,
            summary: `Stored AES-256-GCM class-survey artifact "${rec.title}" (15-yr retention)`,
          });
          return rec;
        });
        return sendJson(res, 201, { record: meta });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, 'vault:rotate');
        const resRot = store.mutate((st) => {
          const out = rotateVaultKek(st, actor);
          appendAudit(st, {
            action: 'VAULT_KEK_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: 'ALL',
            resourceType: 'vault',
            resourceId: out.newKekId,
            summary: `Rotated vault KEK ${out.oldKekId} -> ${out.newKekId} (${out.rewrapped} DEKs rewrapped)`,
          });
          return out;
        });
        return sendJson(res, 200, resRot);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'GET' && vaultDecryptMatch) {
        const actor = requireAuth(req, 'vault:decrypt');
        const recId = decodeURIComponent(vaultDecryptMatch[1]);
        const meta = ((store.getState().vault && store.getState().vault.records) || []).find(
          (r) => r.id === recId
        );
        if (meta) requireClassAccess(actor, meta.classSociety);
        const doc = decryptVaultDocument(store.getState(), recId);
        return sendJson(res, 200, { record: doc });
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, 'vault:hold');
        const recId = decodeURIComponent(vaultHoldMatch[1]);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => {
          const out = setVaultLegalHold(st, recId, body.legalHold !== false, body.reason);
          appendAudit(st, {
            action: 'VAULT_LEGAL_HOLD_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: out.classSociety,
            resourceType: 'vault',
            resourceId: recId,
            summary: `Set legalHold=${out.legalHold} on class-survey vault record "${recId}"`,
          });
          return out;
        });
        return sendJson(res, 200, { record: updated });
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, 'vault:shred');
        const recId = decodeURIComponent(vaultShredMatch[1]);
        const body = await readJsonBody(req);
        const shredded = store.mutate((st) => {
          const out = shredVaultDocument(st, recId, { overrideRetention: Boolean(body.overrideRetention) });
          appendAudit(st, {
            action: 'VAULT_EVIDENCE_SHREDDED',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: out.classSociety,
            resourceType: 'vault',
            resourceId: recId,
            summary: `Cryptographically shredded class-survey vault record "${recId}"`,
          });
          return out;
        });
        return sendJson(res, 200, { record: shredded });
      }

      // Key Rotation (Ed25519 JWKS)
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, 'keys:rotate');
        const rotated = store.mutate((st) => {
          const next = rotateSigningKey(st, actor);
          appendAudit(st, {
            action: 'ED25519_SIGNING_KEY_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: 'ALL',
            resourceType: 'signing_key',
            resourceId: next.kid,
            summary: `Rotated Ed25519 signing key to ${next.kid}`,
          });
          return next;
        });
        return sendJson(res, 200, { kid: rotated.kid, jwks: getJwksDocument(store.getState()) });
      }

      // Zero-Leakage External Portal (Class Surveyor / Marine OEM / Flag-State Inspector)
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const invites = (store.getState().portalInvites || [])
          .filter((i) => canAccessClassSociety(actor, i.classSociety))
          .map((i) => ({
            id: i.id,
            inviteCode: i.inviteCode,
            portalRole: i.portalRole,
            organization: i.organization,
            classSociety: i.classSociety,
            vesselId: i.vesselId,
            status: i.status,
            expiresAt: i.expiresAt,
            createdAt: i.createdAt,
          }));
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        const vessel = findVesselOrThrow(body.vesselId, actor);
        const rawPin = String(body.pin || Math.floor(100000 + Math.random() * 899999));
        const invite = store.mutate((st) => {
          const rec = {
            id: randomId('inv'),
            inviteCode: String(body.inviteCode || `MSF-${Math.random().toString(36).slice(2, 8).toUpperCase()}`).trim(),
            portalRole: String(body.portalRole || 'CLASS_SURVEYOR').toUpperCase(),
            organization: String(body.organization || `${vessel.classSociety} Maritime Surveyor`).trim(),
            classSociety: vessel.classSociety,
            vesselId: vessel.id,
            pinHash: hashSecretPin(rawPin),
            status: 'ACTIVE',
            expiresAt: body.expiresAt || new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString(),
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.portalInvites.push(rec);
          appendAudit(st, {
            action: 'PORTAL_INVITE_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: vessel.classSociety,
            resourceType: 'portal_invite',
            resourceId: rec.id,
            summary: `Created ${rec.portalRole} portal invite for ${rec.organization} (${vessel.name})`,
          });
          return rec;
        });
        return sendJson(res, 201, {
          invite: {
            id: invite.id,
            inviteCode: invite.inviteCode,
            portalRole: invite.portalRole,
            organization: invite.organization,
            classSociety: invite.classSociety,
            vesselId: invite.vesselId,
            status: invite.status,
            expiresAt: invite.expiresAt,
          },
          oneTimePin: rawPin,
        });
      }

      const revokeInviteMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokeInviteMatch) {
        const actor = requireAuth(req, 'portal:admin');
        const inviteId = decodeURIComponent(revokeInviteMatch[1]);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => {
          const inv = (st.portalInvites || []).find((i) => i.id === inviteId);
          if (!inv) {
            const err = new Error(`Portal invite "${inviteId}" not found`);
            err.status = 404;
            err.code = 'INVITE_NOT_FOUND';
            throw err;
          }
          requireClassAccess(actor, inv.classSociety);
          inv.status = 'REVOKED';
          inv.revokedAt = new Date().toISOString();
          if (body.jti) {
            if (!Array.isArray(st.revokedJtis)) st.revokedJtis = [];
            st.revokedJtis.push(String(body.jti));
          }
          appendAudit(st, {
            action: 'PORTAL_INVITE_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: inv.classSociety,
            resourceType: 'portal_invite',
            resourceId: inv.id,
            summary: `Revoked external portal invite "${inv.inviteCode}"`,
          });
          return inv;
        });
        return sendJson(res, 200, { id: updated.id, status: updated.status });
      }

      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const code = String(body.inviteCode || '').trim();
        const pin = String(body.pin || '').trim();
        const st = store.getState();
        const inv = (st.portalInvites || []).find((i) => i.inviteCode === code && i.status === 'ACTIVE');
        if (!inv || !verifySecretPin(pin, inv.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid inviteCode or PIN', code: 'PORTAL_LOGIN_FAILED' });
        }
        if (inv.expiresAt && new Date(inv.expiresAt).getTime() < Date.now()) {
          return sendJson(res, 401, { error: 'Portal invite expired', code: 'INVITE_EXPIRED' });
        }
        const signed = signPortalToken(st, {
          inviteId: inv.id,
          portalRole: inv.portalRole,
          organization: inv.organization,
          classSociety: inv.classSociety,
          vesselId: inv.vesselId,
        });
        store.mutate((s) => {
          appendAudit(s, {
            action: 'PORTAL_SESSION_ISSUED',
            actorId: inv.id,
            actorRole: inv.portalRole,
            classScope: inv.classSociety,
            resourceType: 'portal_session',
            resourceId: signed.payload.jti,
            summary: `External ${inv.portalRole} (${inv.organization}) authenticated for vessel ${inv.vesselId}`,
          });
        });
        return sendJson(res, 200, {
          token: signed.token,
          jti: signed.payload.jti,
          portalRole: inv.portalRole,
          organization: inv.organization,
          vesselId: inv.vesselId,
        });
      }

      if (method === 'GET' && pathname === '/api/portal/dossier') {
        const { payload } = requirePortalAuth(req);
        const st = store.getState();
        const vessel = (st.vessels || []).find((v) => v.id === payload.vesselId);
        if (!vessel) return sendJson(res, 404, { error: 'Assigned vessel not found' });
        const gate = evaluateVesselGate(st, vessel.id);
        // Zero-leakage scoped dossier: NEVER exposes API keys, vault plaintext, KEKs, or other vessels
        return sendJson(res, 200, {
          portalRole: payload.portalRole,
          organization: payload.organization,
          vessel: {
            id: vessel.id,
            name: vessel.name,
            hullNumber: vessel.hullNumber,
            shipyard: vessel.shipyard,
            imoNumber: vessel.imoNumber,
            mmsi: vessel.mmsi,
            classSociety: vessel.classSociety,
            flagState: vessel.flagState,
            complianceTier: vessel.complianceTier,
            requiredRegimes: vessel.requiredRegimes,
            certificate: vessel.certificate,
          },
          gate,
          cbsSystems: (st.cbsSystems || [])
            .filter((s) => s.vesselId === vessel.id)
            .map((s) => ({
              id: s.id,
              name: s.name,
              systemCategory: s.systemCategory,
              oemVendor: s.oemVendor,
              e27ApprovalStatus: s.e27ApprovalStatus,
              firmwareSha256: s.firmwareSha256,
              evaluation: evaluateCbsSystem(s),
              certificate: s.certificate,
            })),
          seaTrials: (st.seaTrials || [])
            .filter((t) => t.vesselId === vessel.id)
            .map((t) => ({
              id: t.id,
              stage: t.stage,
              title: t.title,
              status: t.status,
              evaluation: evaluateSeaTrialRecord(t),
              certificate: t.certificate,
            })),
          jwks: getJwksDocument(st),
        });
      }

      if (method === 'POST' && pathname === '/api/portal/oem-submission') {
        const { payload } = requirePortalAuth(req);
        const body = await readJsonBody(req);
        const st = store.getState();
        const vessel = (st.vessels || []).find((v) => v.id === payload.vesselId);
        if (!vessel) return sendJson(res, 404, { error: 'Assigned vessel not found' });
        const oem = store.mutate((s) => {
          const rec = {
            id: randomId('oem'),
            vesselId: vessel.id,
            classSociety: vessel.classSociety,
            vendorName: String(body.vendorName || payload.organization).trim(),
            e27TypeApprovalRef: String(body.e27TypeApprovalRef || 'SUBMITTED_VIA_PORTAL').trim(),
            signedFirmwarePolicy: Boolean(body.signedFirmwarePolicy),
            psirt72hSla: Boolean(body.psirt72hSla),
            jumpHostMfaEnforced: Boolean(body.jumpHostMfaEnforced),
            status: 'PENDING_REVIEW',
            submittedViaPortal: true,
            approvedBy: null,
            approvedAt: null,
            certificate: null,
            createdAt: new Date().toISOString(),
          };
          s.oemVendors.push(rec);
          appendAudit(s, {
            action: 'PORTAL_OEM_SUBMISSION_RECEIVED',
            actorId: payload.inviteId,
            actorRole: payload.portalRole,
            classScope: vessel.classSociety,
            resourceType: 'oem_vendor',
            resourceId: rec.id,
            summary: `External OEM submission "${rec.vendorName}" received via zero-leakage portal (PENDING_REVIEW)`,
          });
          return rec;
        });
        return sendJson(res, 201, { oemVendor: oem });
      }

      // Webhooks (Dual-Secret HMAC-SHA256 + SSRF Guard + Replay)
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, 'webhooks:read');
        const st = store.getState();
        return sendJson(res, 200, {
          webhooks: st.webhooks || [],
          deliveries: st.webhookDeliveries || [],
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, 'webhooks:write');
        const body = await readJsonBody(req);
        const hook = store.mutate((st) => {
          const created = createWebhook(st, body, { allowLoopback: allowLoopbackWebhooks });
          appendAudit(st, {
            action: 'WEBHOOK_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: 'ALL',
            resourceType: 'webhook',
            resourceId: created.id,
            summary: `Registered webhook "${created.name}" (${created.url})`,
          });
          return created;
        });
        return sendJson(res, 201, { webhook: hook });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, 'webhooks:write');
        const whId = decodeURIComponent(whRotateMatch[1]);
        const rotated = store.mutate((st) => {
          const out = rotateWebhookSecret(st, whId);
          appendAudit(st, {
            action: 'WEBHOOK_SECRET_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            classScope: 'ALL',
            resourceType: 'webhook',
            resourceId: whId,
            summary: `Rotated dual-secret HMAC signing key for webhook "${whId}"`,
          });
          return out;
        });
        return sendJson(res, 200, { webhook: rotated });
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

      // CSV Exports (OWASP Formula-Injection Neutralized)
      if (method === 'GET' && pathname === '/api/exports/cbs.csv') {
        const actor = requireAuth(req, 'exports:read');
        const csv = exportCbsInventoryCsv(store.getState(), actor.classScope || 'ALL');
        return sendText(res, 200, csv, 'text/csv; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
        const actor = requireAuth(req, 'exports:read');
        const csv = exportIncidentsCsv(store.getState(), actor.classScope || 'ALL');
        return sendText(res, 200, csv, 'text/csv; charset=utf-8');
      }

      // Hash-Chained Audit Ledger & Verification
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, 'audit:read');
        const st = store.getState();
        const logs = (st.auditLog || []).filter((e) => canAccessClassSociety(actor, e.classScope));
        return sendJson(res, 200, {
          verification: verifyAuditChain(st.auditLog || []),
          entries: logs.slice(-200).reverse(),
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
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      if (!res.headersSent) {
        sendJson(res, 500, { error: err.message || 'Unhandled server error' });
      }
    });
  });

  return {
    server,
    store,
    sseHub,
    listen(port = Number(process.env.PORT || 3111), host = '127.0.0.1') {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => {
          const addr = server.address();
          resolve({ port: addr.port, host: addr.address, url: `http://${addr.address}:${addr.port}` });
        });
      });
    },
    close() {
      sseHub.closeAll();
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections();
      }
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3111);
  const instance = createMarSecForgeServer();
  instance.listen(port, '0.0.0.0').then(({ port: bound }) => {
    console.log(`MarSecForge IACS UR E26/E27 Studio running on http://127.0.0.1:${bound}`);
  });
}

module.exports = { createMarSecForgeServer };
