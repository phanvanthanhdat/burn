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
  canAccessChemRegion,
} = require('./security');
const {
  validateEpaRmpId,
  validateCasNumber,
  classifyChemFacilityScope,
  buildDefaultChemControls,
  evaluateSisAsset,
  evaluatePhaOrSspReview,
  evaluateMocOrPatchItem,
  evaluateChemIncident,
} = require('./chemsec-engine');
const {
  NON_WAIVABLE_CODES,
  evaluateFacilityGate,
  buildComplexOverview,
  runFacilityRadar,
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
  buildCfatsRmpDossierBundle,
  exportCfatsRmpDossierHtml,
  exportSisAssetsCsv,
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

function createChemSecForgeServer(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'chemsecforge-state.json');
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

  function requireRegionAccess(actor, chemRegion) {
    if (!canAccessChemRegion(actor, chemRegion)) {
      const err = new Error(`Actor regionScope "${actor.regionScope}" cannot access "${chemRegion}"`);
      err.status = 403;
      err.code = 'REGION_SCOPE_FORBIDDEN';
      throw err;
    }
  }

  function requireNotSelfApproval(actor, createdBy) {
    if (createdBy && actor && actor.id === createdBy) {
      const err = new Error('Separation of Duties violation: creator cannot self-approve this record');
      err.status = 409;
      err.code = 'SOD_VIOLATION';
      throw err;
    }
  }

  function getFacilityOrThrow(state, facilityId) {
    const fac = (state.facilities || []).find((f) => f.id === facilityId);
    if (!fac) {
      const err = new Error(`Chemical facility "${facilityId}" not found`);
      err.status = 404;
      err.code = 'FACILITY_NOT_FOUND';
      throw err;
    }
    return fac;
  }

  function requirePortalAuth(req) {
    const token =
      req.headers['x-portal-token'] ||
      (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
        ? req.headers.authorization.slice(7).trim()
        : '');
    const ver = verifyPortalToken(store.getState(), token);
    if (!ver.valid) {
      const err = new Error(`Invalid or revoked portal token: ${ver.reason}`);
      err.status = 401;
      err.code = 'PORTAL_UNAUTHORIZED';
      throw err;
    }
    return ver;
  }

  function serveStatic(res, relPath) {
    const safeRel = relPath === '/' ? 'index.html' : relPath === '/portal' ? 'portal.html' : relPath.replace(/^\/+/, '');
    const full = path.resolve(PUBLIC_DIR, safeRel);
    if (!full.startsWith(path.resolve(PUBLIC_DIR))) {
      return sendJson(res, 403, { error: 'Forbidden path', code: 'FORBIDDEN' });
    }
    if (!fs.existsSync(full) || fs.statSync(full).isDirectory()) {
      return sendJson(res, 404, { error: 'Static asset not found', code: 'NOT_FOUND' });
    }
    const ext = path.extname(full).toLowerCase();
    setSecurityHeaders(res);
    res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
    res.end(fs.readFileSync(full));
  }

  async function notifyEvent(eventName, payload, regionScope = 'ALL') {
    sseHub.broadcast(eventName, payload, regionScope);
    const deliveries = await emitWebhookEvent(store.getState(), eventName, payload, {
      allowLoopback: allowLoopbackWebhooks,
    });
    if (deliveries.length > 0) store.save();
    return deliveries;
  }

  async function handleRequest(req, res) {
    const parsedUrl = new URL(req.url, 'http://127.0.0.1');
    const pathname = parsedUrl.pathname;
    const method = req.method.toUpperCase();

    try {
      // Static Studio / Portal / Widget Assets
      if (
        method === 'GET' &&
        (pathname === '/' ||
          pathname === '/portal' ||
          pathname === '/index.html' ||
          pathname === '/portal.html' ||
          pathname === '/styles.css' ||
          pathname === '/app.js' ||
          pathname === '/portal.js' ||
          pathname === '/widget.js')
      ) {
        return serveStatic(res, pathname);
      }

      // Public Health
      if (method === 'GET' && pathname === '/health') {
        const st = store.getState();
        return sendJson(res, 200, {
          ok: true,
          product: 'ChemSecForge',
          version: '1.0.0',
          standards: st.meta.standards,
          facilitiesCount: (st.facilities || []).length,
          timestamp: new Date().toISOString(),
        });
      }

      // Public JWKS Discovery
      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwksDocument(store.getState()));
      }

      // Zero-Leakage Public Posture Summary (used by widget.js)
      if (method === 'GET' && pathname === '/api/public/posture') {
        const ov = buildComplexOverview(store.getState(), { regionScope: 'ALL' });
        return sendJson(res, 200, {
          product: 'ChemSecForge',
          totalFacilities: ov.totalFacilities,
          facilitiesPassed: ov.facilitiesPassed,
          facilitiesBlocked: ov.facilitiesBlocked,
          facilitiesFrozen: ov.facilitiesFrozen,
          totalSisAssets: ov.totalSisAssets,
          generatedAt: ov.generatedAt,
        });
      }

      // Real-Time SSE Stream
      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, 'overview:read');
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, actor);
        return;
      }

      // Complex Overview & Exact BigInt Exposure
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, 'overview:read');
        return sendJson(res, 200, buildComplexOverview(store.getState(), actor));
      }

      // Facilities List & Registration
      if (method === 'GET' && pathname === '/api/facilities') {
        const actor = requireAuth(req, 'facilities:read');
        const facilities = (store.getState().facilities || []).filter((f) =>
          canAccessChemRegion(actor, f.chemRegion)
        );
        return sendJson(res, 200, { facilities });
      }

      if (method === 'POST' && pathname === '/api/facilities') {
        const actor = requireAuth(req, 'facilities:write');
        const body = await readJsonBody(req);
        const rmpVer = validateEpaRmpId(body.epaRmpId);
        if (!rmpVer.valid) {
          return sendJson(res, 400, { error: rmpVer.reason, code: 'INVALID_EPA_RMP_ID' });
        }
        const casVer = validateCasNumber(body.primaryCoiCas);
        if (!casVer.valid) {
          return sendJson(res, 400, { error: casVer.reason, code: 'INVALID_CAS_NUMBER' });
        }
        const scope = classifyChemFacilityScope({
          ...body,
          primaryCoiCas: casVer.normalized,
          primaryCoiName: body.primaryCoiName || casVer.chemicalName,
        });
        requireRegionAccess(actor, scope.chemRegion);

        const created = store.mutate((st) => {
          const dup = (st.facilities || []).find((f) => f.epaRmpId === rmpVer.normalized);
          if (dup) {
            const err = new Error(`Chemical facility with EPA RMP ID "${rmpVer.formatted}" already registered`);
            err.status = 409;
            err.code = 'DUPLICATE_RMP_ID';
            throw err;
          }
          const fac = {
            id: randomId('fac'),
            name: String(body.name || 'Chemical Process Facility').trim(),
            operatorName: String(body.operatorName || 'Chemical Operating Company').trim(),
            epaRmpId: rmpVer.normalized,
            epaRmpFormatted: rmpVer.formatted,
            ...scope,
            sspApprovalRef: String(body.sspApprovalRef || `DHS-CFATS-SSP-${new Date().getFullYear()}`).trim(),
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.facilities.push(fac);
          const controls = buildDefaultChemControls(fac.id, fac.chemRegion, 'PENDING');
          st.controls.push(...controls);
          appendAudit(st, {
            action: 'FACILITY_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.chemRegion,
            resourceType: 'facility',
            resourceId: fac.id,
            summary: `Registered chemical facility "${fac.name}" (RMP ${fac.epaRmpFormatted}, CAS ${fac.primaryCoiCas}, ${fac.cfatsTier})`,
            details: { epaRmpId: fac.epaRmpId, primaryCoiCas: fac.primaryCoiCas, cfatsTier: fac.cfatsTier },
          });
          return { facility: fac, controls };
        });

        await notifyEvent('facility.registered', { facilityId: created.facility.id, epaRmpId: created.facility.epaRmpId }, created.facility.chemRegion);
        return sendJson(res, 201, created);
      }

      // Facility Gate Evaluation
      const gateMatch = pathname.match(/^\/api\/facilities\/([^/]+)\/gate$/);
      if (method === 'GET' && gateMatch) {
        const actor = requireAuth(req, 'facilities:read');
        const facilityId = decodeURIComponent(gateMatch[1]);
        const fac = getFacilityOrThrow(store.getState(), facilityId);
        requireRegionAccess(actor, fac.chemRegion);
        return sendJson(res, 200, evaluateFacilityGate(store.getState(), facilityId));
      }

      // Facility Certification (2FA e-Sig -> CSFC1 Ed25519 Certificate)
      const certMatch = pathname.match(/^\/api\/facilities\/([^/]+)\/certify$/);
      if (method === 'POST' && certMatch) {
        const actor = requireAuth(req, 'facilities:certify');
        const facilityId = decodeURIComponent(certMatch[1]);
        const body = await readJsonBody(req);
        const st = store.getState();
        const fac = getFacilityOrThrow(st, facilityId);
        requireRegionAccess(actor, fac.chemRegion);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'CFATS_RMP_FACILITY_CERTIFIED', [
          'CFATS_RMP_FACILITY_CERTIFIED',
        ]);
        const gate = evaluateFacilityGate(st, facilityId);
        if (gate.decision !== 'PASS') {
          return sendJson(res, 409, {
            error: `Cannot certify chemical facility "${facilityId}" while gate decision is ${gate.decision}`,
            code: 'GATE_NOT_PASSED',
            decision: gate.decision,
            blockers: gate.blockers,
          });
        }
        const out = store.mutate((s) => {
          const target = getFacilityOrThrow(s, facilityId);
          const payload = {
            type: 'CHEMSEC_FACILITY_READINESS',
            facilityId: target.id,
            epaRmpId: target.epaRmpId,
            primaryCoiCas: target.primaryCoiCas,
            cfatsTier: target.cfatsTier,
            rmpProgramLevel: target.rmpProgramLevel,
            controlScorePct: gate.controlScorePct,
            decision: gate.decision,
            esig,
          };
          const cert = signCertificate(s, 'CSFC1', payload);
          target.lastCertifiedAt = esig.signedAt;
          target.lastCertifiedBy = actor.id;
          target.readinessCertificate = cert.token;
          appendAudit(s, {
            action: 'FACILITY_CERTIFIED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.chemRegion,
            resourceType: 'facility',
            resourceId: target.id,
            summary: `Issued CSFC1 CFATS/RMP/SIS readiness certificate for "${target.name}"`,
            details: { kid: cert.kid, signatureMeaning: esig.signatureMeaning },
          });
          return { facilityId: target.id, gate, certificate: cert.token, kid: cert.kid, esig };
        });
        await notifyEvent('facility.certified', { facilityId, kid: out.kid }, fac.chemRegion);
        return sendJson(res, 200, out);
      }

      // Facility CFATS / EPA RMP Dossier JSON & Printable HTML
      const dossierMatch = pathname.match(/^\/api\/facilities\/([^/]+)\/rmp-dossier$/);
      if (method === 'GET' && dossierMatch) {
        const actor = requireAuth(req, 'exports:read');
        const facilityId = decodeURIComponent(dossierMatch[1]);
        const fac = getFacilityOrThrow(store.getState(), facilityId);
        requireRegionAccess(actor, fac.chemRegion);
        return sendJson(res, 200, buildCfatsRmpDossierBundle(store.getState(), facilityId));
      }

      const dossierHtmlMatch = pathname.match(/^\/api\/facilities\/([^/]+)\/rmp-dossier\.html$/);
      if (method === 'GET' && dossierHtmlMatch) {
        const actor = requireAuth(req, 'exports:read');
        const facilityId = decodeURIComponent(dossierHtmlMatch[1]);
        const fac = getFacilityOrThrow(store.getState(), facilityId);
        requireRegionAccess(actor, fac.chemRegion);
        return sendText(res, 200, exportCfatsRmpDossierHtml(store.getState(), facilityId), 'text/html; charset=utf-8');
      }

      // Controls List & Update
      if (method === 'GET' && pathname === '/api/controls') {
        const actor = requireAuth(req, 'controls:read');
        const facilityId = parsedUrl.searchParams.get('facilityId');
        const controls = (store.getState().controls || []).filter(
          (c) => canAccessChemRegion(actor, c.chemRegion) && (!facilityId || c.facilityId === facilityId)
        );
        return sendJson(res, 200, { controls });
      }

      const ctrlPatchMatch = pathname.match(/^\/api\/controls\/([^/]+)$/);
      if (method === 'PATCH' && ctrlPatchMatch) {
        const actor = requireAuth(req, 'controls:write');
        const ctrlId = decodeURIComponent(ctrlPatchMatch[1]);
        const body = await readJsonBody(req);
        const validStatuses = new Set(['PENDING', 'IN_PROGRESS', 'VERIFIED', 'FAILED']);
        const nextStatus = String(body.status || '').toUpperCase();
        if (!validStatuses.has(nextStatus)) {
          return sendJson(res, 400, { error: `Invalid control status "${body.status}"`, code: 'INVALID_STATUS' });
        }
        const updated = store.mutate((st) => {
          const ctrl = (st.controls || []).find((c) => c.id === ctrlId);
          if (!ctrl) {
            const err = new Error(`Control "${ctrlId}" not found`);
            err.status = 404;
            err.code = 'CONTROL_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, ctrl.chemRegion);
          ctrl.status = nextStatus;
          if (body.evidenceSummary !== undefined) ctrl.evidenceSummary = String(body.evidenceSummary);
          ctrl.updatedBy = actor.id;
          ctrl.updatedAt = new Date().toISOString();
          appendAudit(st, {
            action: 'CONTROL_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: ctrl.chemRegion,
            resourceType: 'control',
            resourceId: ctrl.id,
            summary: `Updated control ${ctrl.code} on ${ctrl.facilityId} to ${ctrl.status}`,
            details: { status: ctrl.status },
          });
          return ctrl;
        });
        return sendJson(res, 200, { control: updated });
      }

      // IEC 61511 Safety PLCs & BPCS/DCS OT Assets
      if (method === 'GET' && pathname === '/api/sis-assets') {
        const actor = requireAuth(req, 'sis:read');
        const facilityId = parsedUrl.searchParams.get('facilityId');
        const assets = (store.getState().sisAssets || [])
          .filter((a) => canAccessChemRegion(actor, a.chemRegion) && (!facilityId || a.facilityId === facilityId))
          .map((a) => ({ ...a, evaluation: evaluateSisAsset(a) }));
        return sendJson(res, 200, { sisAssets: assets });
      }

      if (method === 'POST' && pathname === '/api/sis-assets') {
        const actor = requireAuth(req, 'sis:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => {
          const fac = getFacilityOrThrow(st, body.facilityId);
          requireRegionAccess(actor, fac.chemRegion);
          const asset = {
            id: randomId('sis'),
            facilityId: fac.id,
            chemRegion: fac.chemRegion,
            name: String(body.name || 'IEC 61511 Safety PLC').trim(),
            assetType: String(body.assetType || 'IEC61511_SAFETY_PLC').toUpperCase(),
            vendorName: String(body.vendorName || 'SIS Vendor').trim(),
            silLevel: String(body.silLevel || 'SIL_3').toUpperCase(),
            purdueLevel: Number.isFinite(Number(body.purdueLevel)) ? Number(body.purdueLevel) : 1,
            isSafetyInstrumentedSystem: body.isSafetyInstrumentedSystem !== false,
            bpcsSisAirGapped: Boolean(body.bpcsSisAirGapped),
            safetyPlcKeySwitchRunLocked: Boolean(body.safetyPlcKeySwitchRunLocked),
            noDirectInternetExposure: Boolean(body.noDirectInternetExposure),
            unidirectionalDiodeOrDmz: Boolean(body.unidirectionalDiodeOrDmz),
            phishingResistantMfa: Boolean(body.phishingResistantMfa),
            passiveOtDpiActive: Boolean(body.passiveOtDpiActive),
            firmwareSha256: String(body.firmwareSha256 || '').trim(),
            approvalStatus: 'PENDING_CISO',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.sisAssets.push(asset);
          appendAudit(st, {
            action: 'SIS_ASSET_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.chemRegion,
            resourceType: 'sis_asset',
            resourceId: asset.id,
            summary: `Registered SIS/OT asset "${asset.name}" (${asset.silLevel}) on ${fac.id}`,
            details: { bpcsSisAirGapped: asset.bpcsSisAirGapped, safetyPlcKeySwitchRunLocked: asset.safetyPlcKeySwitchRunLocked },
          });
          return { sisAsset: asset, evaluation: evaluateSisAsset(asset) };
        });
        return sendJson(res, 201, created);
      }

      const sisPatchMatch = pathname.match(/^\/api\/sis-assets\/([^/]+)$/);
      if (method === 'PATCH' && sisPatchMatch) {
        const actor = requireAuth(req, 'sis:write');
        const assetId = decodeURIComponent(sisPatchMatch[1]);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => {
          const asset = (st.sisAssets || []).find((a) => a.id === assetId);
          if (!asset) {
            const err = new Error(`SIS/OT asset "${assetId}" not found`);
            err.status = 404;
            err.code = 'SIS_ASSET_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, asset.chemRegion);
          const fields = [
            'name',
            'vendorName',
            'silLevel',
            'purdueLevel',
            'isSafetyInstrumentedSystem',
            'bpcsSisAirGapped',
            'safetyPlcKeySwitchRunLocked',
            'noDirectInternetExposure',
            'unidirectionalDiodeOrDmz',
            'phishingResistantMfa',
            'passiveOtDpiActive',
            'firmwareSha256',
          ];
          for (const f of fields) {
            if (body[f] !== undefined) asset[f] = body[f];
          }
          asset.approvalStatus = 'PENDING_CISO';
          asset.updatedBy = actor.id;
          asset.updatedAt = new Date().toISOString();
          appendAudit(st, {
            action: 'SIS_ASSET_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: asset.chemRegion,
            resourceType: 'sis_asset',
            resourceId: asset.id,
            summary: `Updated SIS/OT asset "${asset.name}" (reset to PENDING_CISO)`,
            details: {},
          });
          return { sisAsset: asset, evaluation: evaluateSisAsset(asset) };
        });
        return sendJson(res, 200, updated);
      }

      const sisApproveMatch = pathname.match(/^\/api\/sis-assets\/([^/]+)\/approve$/);
      if (method === 'POST' && sisApproveMatch) {
        const actor = requireAuth(req, 'sis:approve');
        const assetId = decodeURIComponent(sisApproveMatch[1]);
        const body = await readJsonBody(req);
        const out = store.mutate((st) => {
          const asset = (st.sisAssets || []).find((a) => a.id === assetId);
          if (!asset) {
            const err = new Error(`SIS/OT asset "${assetId}" not found`);
            err.status = 404;
            err.code = 'SIS_ASSET_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, asset.chemRegion);
          requireNotSelfApproval(actor, asset.createdBy);
          const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'IEC61511_SIS_AIRGAP_APPROVED', [
            'IEC61511_SIS_AIRGAP_APPROVED',
          ]);
          const trial = evaluateSisAsset({ ...asset, approvalStatus: 'APPROVED' });
          if (!trial.compliant) {
            const err = new Error(`Cannot approve non-compliant SIS/OT asset: ${trial.blockers.join('; ')}`);
            err.status = 409;
            err.code = 'SIS_SAFETY_CONTROLS_FAILED';
            throw err;
          }
          asset.approvalStatus = 'APPROVED';
          asset.approvedBy = actor.id;
          asset.approvedAt = esig.signedAt;
          asset.esig = esig;
          const cert = signCertificate(st, 'CSIS1', {
            type: 'CHEMSEC_SIS_AIRGAP_KEYSWITCH',
            assetId: asset.id,
            facilityId: asset.facilityId,
            silLevel: asset.silLevel,
            firmwareSha256: asset.firmwareSha256,
            esig,
          });
          asset.certificate = cert.token;
          appendAudit(st, {
            action: 'SIS_ASSET_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: asset.chemRegion,
            resourceType: 'sis_asset',
            resourceId: asset.id,
            summary: `Dual-control approved SIS/OT asset "${asset.name}" with CSIS1 certificate`,
            details: { kid: cert.kid },
          });
          return { sisAsset: asset, certificate: cert.token, kid: cert.kid, esig };
        });
        await notifyEvent('sis.approved', { assetId, facilityId: out.sisAsset.facilityId }, out.sisAsset.chemRegion);
        return sendJson(res, 200, out);
      }

      // 5-Year EPA RMP Cyber-PHA, CFATS SSP & Hardwired ESD Drills
      if (method === 'GET' && pathname === '/api/pha-reviews') {
        const actor = requireAuth(req, 'pha:read');
        const facilityId = parsedUrl.searchParams.get('facilityId');
        const phaReviews = (store.getState().phaReviews || [])
          .filter((r) => canAccessChemRegion(actor, r.chemRegion) && (!facilityId || r.facilityId === facilityId))
          .map((r) => ({ ...r, evaluation: evaluatePhaOrSspReview(r) }));
        return sendJson(res, 200, { phaReviews });
      }

      if (method === 'POST' && pathname === '/api/pha-reviews') {
        const actor = requireAuth(req, 'pha:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => {
          const fac = getFacilityOrThrow(st, body.facilityId);
          requireRegionAccess(actor, fac.chemRegion);
          const review = {
            id: randomId('pha'),
            facilityId: fac.id,
            chemRegion: fac.chemRegion,
            stage: String(body.stage || 'EPA_RMP_5YR_REVAL').toUpperCase(),
            title: String(body.title || 'EPA RMP 5-Year Cyber-PHA & Hardwired ESD Drill').trim(),
            rmpPhaAgeDays: Number.isFinite(Number(body.rmpPhaAgeDays)) ? Number(body.rmpPhaAgeDays) : 0,
            cfatsRbps12VettingCurrent: Boolean(body.cfatsRbps12VettingCurrent),
            unresolvedHighRiskLopaFindings: Math.max(0, Number(body.unresolvedHighRiskLopaFindings || 0)),
            minorObservationsCount: Math.max(0, Number(body.minorObservationsCount || 0)),
            hardwiredEsdDrillVerified: Boolean(body.hardwiredEsdDrillVerified),
            esdSafeStateSeconds: Number.isFinite(Number(body.esdSafeStateSeconds)) ? Number(body.esdSafeStateSeconds) : 30,
            offlineGoldenSisBackupVerified: Boolean(body.offlineGoldenSisBackupVerified),
            goldenSisBackupSha256: String(body.goldenSisBackupSha256 || '').trim(),
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.phaReviews.push(review);
          appendAudit(st, {
            action: 'PHA_REVIEW_SUBMITTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.chemRegion,
            resourceType: 'pha_review',
            resourceId: review.id,
            summary: `Submitted ${review.stage} "${review.title}" for ${fac.id}`,
            details: { rmpPhaAgeDays: review.rmpPhaAgeDays, esdSafeStateSeconds: review.esdSafeStateSeconds },
          });
          return { phaReview: review, evaluation: evaluatePhaOrSspReview(review) };
        });
        return sendJson(res, 201, created);
      }

      const phaPatchMatch = pathname.match(/^\/api\/pha-reviews\/([^/]+)$/);
      if (method === 'PATCH' && phaPatchMatch) {
        const actor = requireAuth(req, 'pha:write');
        const reviewId = decodeURIComponent(phaPatchMatch[1]);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => {
          const rev = (st.phaReviews || []).find((r) => r.id === reviewId);
          if (!rev) {
            const err = new Error(`PHA/SSP review "${reviewId}" not found`);
            err.status = 404;
            err.code = 'PHA_REVIEW_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, rev.chemRegion);
          const fields = [
            'title',
            'stage',
            'rmpPhaAgeDays',
            'cfatsRbps12VettingCurrent',
            'unresolvedHighRiskLopaFindings',
            'minorObservationsCount',
            'hardwiredEsdDrillVerified',
            'esdSafeStateSeconds',
            'offlineGoldenSisBackupVerified',
            'goldenSisBackupSha256',
          ];
          for (const f of fields) {
            if (body[f] !== undefined) rev[f] = body[f];
          }
          rev.status = 'PENDING_APPROVAL';
          rev.updatedBy = actor.id;
          rev.updatedAt = new Date().toISOString();
          return { phaReview: rev, evaluation: evaluatePhaOrSspReview(rev) };
        });
        return sendJson(res, 200, updated);
      }

      const phaApproveMatch = pathname.match(/^\/api\/pha-reviews\/([^/]+)\/approve$/);
      if (method === 'POST' && phaApproveMatch) {
        const actor = requireAuth(req, 'pha:approve');
        const reviewId = decodeURIComponent(phaApproveMatch[1]);
        const body = await readJsonBody(req);
        const out = store.mutate((st) => {
          const rev = (st.phaReviews || []).find((r) => r.id === reviewId);
          if (!rev) {
            const err = new Error(`PHA/SSP review "${reviewId}" not found`);
            err.status = 404;
            err.code = 'PHA_REVIEW_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, rev.chemRegion);
          requireNotSelfApproval(actor, rev.createdBy);
          const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'RMP_PHA_SSP_ESD_APPROVED', [
            'RMP_PHA_SSP_ESD_APPROVED',
          ]);
          const trial = evaluatePhaOrSspReview({ ...rev, status: 'APPROVED' });
          if (!trial.ready) {
            const err = new Error(`Cannot approve PHA/SSP/ESD review: ${trial.blockers.join('; ')}`);
            err.status = 409;
            err.code = 'PHA_REVIEW_NOT_READY';
            throw err;
          }
          rev.status = 'APPROVED';
          rev.approvedBy = actor.id;
          rev.approvedAt = esig.signedAt;
          rev.esig = esig;
          const cert = signCertificate(st, 'CSPH1', {
            type: 'CHEMSEC_RMP_PHA_SSP_ESD',
            reviewId: rev.id,
            facilityId: rev.facilityId,
            stage: rev.stage,
            rmpPhaAgeDays: rev.rmpPhaAgeDays,
            esdSafeStateSeconds: rev.esdSafeStateSeconds,
            esig,
          });
          rev.certificate = cert.token;
          appendAudit(st, {
            action: 'PHA_REVIEW_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: rev.chemRegion,
            resourceType: 'pha_review',
            resourceId: rev.id,
            summary: `Dual-control approved ${rev.stage} "${rev.title}" with CSPH1 certificate`,
            details: { kid: cert.kid },
          });
          return { phaReview: rev, certificate: cert.token, kid: cert.kid, esig };
        });
        await notifyEvent('pha.approved', { reviewId, facilityId: out.phaReview.facilityId }, out.phaReview.chemRegion);
        return sendJson(res, 200, out);
      }

      // SIS/DCS MOC Maintenance Windows & CISA KEV OT Patch SLAs
      if (method === 'GET' && pathname === '/api/moc-patches') {
        const actor = requireAuth(req, 'moc:read');
        const facilityId = parsedUrl.searchParams.get('facilityId');
        const items = (store.getState().mocPatchItems || [])
          .filter((m) => canAccessChemRegion(actor, m.chemRegion) && (!facilityId || m.facilityId === facilityId))
          .map((m) => ({ ...m, evaluation: evaluateMocOrPatchItem(m) }));
        return sendJson(res, 200, { mocPatchItems: items });
      }

      if (method === 'POST' && pathname === '/api/moc-patches') {
        const actor = requireAuth(req, 'moc:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => {
          const fac = getFacilityOrThrow(st, body.facilityId);
          requireRegionAccess(actor, fac.chemRegion);
          const kind = String(body.kind || 'SIS_MOC_MAINTENANCE_WINDOW').toUpperCase();
          const item = {
            id: randomId('moc'),
            facilityId: fac.id,
            chemRegion: fac.chemRegion,
            kind,
            title: String(body.title || 'SIS MOC Maintenance Window').trim(),
            vendorName: body.vendorName ? String(body.vendorName).trim() : '',
            cveId: body.cveId ? String(body.cveId).trim().toUpperCase() : '',
            severity: String(body.severity || 'CRITICAL').toUpperCase(),
            discoveredAt: body.discoveredAt || new Date().toISOString(),
            expiresAt: body.expiresAt || new Date(Date.now() + 24 * 3600 * 1000).toISOString(),
            processSafetyManagerAuthorized: Boolean(body.processSafetyManagerAuthorized),
            mocTicketApproved: Boolean(body.mocTicketApproved),
            mfaAndJumpHostRecorded: Boolean(body.mfaAndJumpHostRecorded),
            noRemoteSisBypassAllowed: Boolean(body.noRemoteSisBypassAllowed),
            compensatingControls: body.compensatingControls ? String(body.compensatingControls).trim() : '',
            status: 'OPEN',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.mocPatchItems.push(item);
          appendAudit(st, {
            action: 'MOC_PATCH_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.chemRegion,
            resourceType: 'moc_patch',
            resourceId: item.id,
            summary: `Created ${item.kind} "${item.title}" on ${fac.id}`,
            details: { kind: item.kind, cveId: item.cveId },
          });
          return { item, evaluation: evaluateMocOrPatchItem(item) };
        });
        return sendJson(res, 201, created);
      }

      const mocApproveMatch = pathname.match(/^\/api\/moc-patches\/([^/]+)\/approve$/);
      if (method === 'POST' && mocApproveMatch) {
        const actor = requireAuth(req, 'moc:approve');
        const itemId = decodeURIComponent(mocApproveMatch[1]);
        const body = await readJsonBody(req);
        const out = store.mutate((st) => {
          const item = (st.mocPatchItems || []).find((m) => m.id === itemId);
          if (!item) {
            const err = new Error(`MOC/Patch item "${itemId}" not found`);
            err.status = 404;
            err.code = 'MOC_PATCH_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, item.chemRegion);
          requireNotSelfApproval(actor, item.createdBy);
          const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'SIS_MOC_KEV_PATCH_APPROVED', [
            'SIS_MOC_KEV_PATCH_APPROVED',
          ]);
          if (body.compensatingControls !== undefined) {
            item.compensatingControls = String(body.compensatingControls).trim();
          }
          const targetStatus =
            item.kind === 'CHEM_OT_PATCH'
              ? String(body.status || 'PATCHED').toUpperCase()
              : String(body.status || 'APPROVED').toUpperCase();
          const trial = evaluateMocOrPatchItem({ ...item, status: targetStatus });
          if (!trial.compliant) {
            const err = new Error(`Cannot approve MOC/Patch item: ${trial.blockers.join('; ')}`);
            err.status = 409;
            err.code = 'MOC_PATCH_NON_COMPLIANT';
            throw err;
          }
          item.status = targetStatus;
          item.approvedBy = actor.id;
          item.approvedAt = esig.signedAt;
          item.esig = esig;
          const cert = signCertificate(st, 'CSMC1', {
            type: 'CHEMSEC_SIS_MOC_PATCH',
            itemId: item.id,
            facilityId: item.facilityId,
            kind: item.kind,
            status: item.status,
            esig,
          });
          item.certificate = cert.token;
          appendAudit(st, {
            action: 'MOC_PATCH_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: item.chemRegion,
            resourceType: 'moc_patch',
            resourceId: item.id,
            summary: `Approved ${item.kind} "${item.title}" (${item.status}) with CSMC1 certificate`,
            details: { kid: cert.kid, status: item.status },
          });
          return { item, certificate: cert.token, kid: cert.kid, esig };
        });
        return sendJson(res, 200, out);
      }

      // 15-Minute NRC/EPA & 24-Hour DHS CISA CFATS Cyber Incidents
      if (method === 'GET' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:read');
        const facilityId = parsedUrl.searchParams.get('facilityId');
        const incidents = (store.getState().incidents || [])
          .filter((i) => canAccessChemRegion(actor, i.chemRegion) && (!facilityId || i.facilityId === facilityId))
          .map((i) => ({ ...i, evaluation: evaluateChemIncident(i) }));
        return sendJson(res, 200, { incidents });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => {
          const fac = getFacilityOrThrow(st, body.facilityId);
          requireRegionAccess(actor, fac.chemRegion);
          const inc = {
            id: randomId('inc'),
            facilityId: fac.id,
            chemRegion: fac.chemRegion,
            category: String(body.category || 'SIS_SAFETY_PLC_INTRUSION').toUpperCase(),
            severity: String(body.severity || 'CRITICAL').toUpperCase(),
            status: 'OPEN',
            involvesToxicReleaseOrEsdTrip: Boolean(body.involvesToxicReleaseOrEsdTrip),
            detectedAt: body.detectedAt || new Date().toISOString(),
            nrcEpaNotifiedAt: body.nrcEpaNotifiedAt || null,
            cisaCfatsNotifiedAt: body.cisaCfatsNotifiedAt || null,
            hardwiredEsdSafeStateVerified: Boolean(body.hardwiredEsdSafeStateVerified),
            summary: String(body.summary || 'Chemical OT / SIS security incident').trim(),
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.incidents.unshift(inc);
          appendAudit(st, {
            action: 'INCIDENT_REPORTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.chemRegion,
            resourceType: 'incident',
            resourceId: inc.id,
            summary: `Reported ${inc.severity} ${inc.category} incident on ${fac.id}`,
            details: { involvesToxicReleaseOrEsdTrip: inc.involvesToxicReleaseOrEsdTrip },
          });
          return { incident: inc, evaluation: evaluateChemIncident(inc) };
        });
        await notifyEvent('incident.reported', { incidentId: created.incident.id, facilityId: created.incident.facilityId }, created.incident.chemRegion);
        return sendJson(res, 201, created);
      }

      const incNotifyMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/notify-regulators$/);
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
          requireRegionAccess(actor, inc.chemRegion);
          const nowIso = new Date().toISOString();
          if (body.notifyNrcEpa !== false) inc.nrcEpaNotifiedAt = inc.nrcEpaNotifiedAt || nowIso;
          if (body.notifyCisaCfats !== false) inc.cisaCfatsNotifiedAt = inc.cisaCfatsNotifiedAt || nowIso;
          if (body.hardwiredEsdSafeStateVerified !== undefined) {
            inc.hardwiredEsdSafeStateVerified = Boolean(body.hardwiredEsdSafeStateVerified);
          }
          if (inc.status === 'OPEN') inc.status = 'CONTAINED';
          appendAudit(st, {
            action: 'INCIDENT_REGULATORS_NOTIFIED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: inc.chemRegion,
            resourceType: 'incident',
            resourceId: inc.id,
            summary: `Logged NRC/EPA (15m) & DHS CISA CFATS (24h) notifications for ${inc.id}`,
            details: { nrcEpaNotifiedAt: inc.nrcEpaNotifiedAt, cisaCfatsNotifiedAt: inc.cisaCfatsNotifiedAt },
          });
          return { incident: inc, evaluation: evaluateChemIncident(inc) };
        });
        return sendJson(res, 200, updated);
      }

      const incCloseMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/);
      if (method === 'POST' && incCloseMatch) {
        const actor = requireAuth(req, 'incidents:close');
        const incId = decodeURIComponent(incCloseMatch[1]);
        const body = await readJsonBody(req);
        const out = store.mutate((st) => {
          const inc = (st.incidents || []).find((i) => i.id === incId);
          if (!inc) {
            const err = new Error(`Incident "${incId}" not found`);
            err.status = 404;
            err.code = 'INCIDENT_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, inc.chemRegion);
          requireNotSelfApproval(actor, inc.createdBy);
          const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'NRC_CISA_CHEM_INCIDENT_CLOSED', [
            'NRC_CISA_CHEM_INCIDENT_CLOSED',
          ]);
          const nowIso = esig.signedAt;
          if (inc.involvesToxicReleaseOrEsdTrip && !inc.nrcEpaNotifiedAt) inc.nrcEpaNotifiedAt = nowIso;
          if (!inc.cisaCfatsNotifiedAt) inc.cisaCfatsNotifiedAt = nowIso;
          inc.hardwiredEsdSafeStateVerified = true;
          inc.status = 'CLOSED';
          inc.closedBy = actor.id;
          inc.closedAt = nowIso;
          inc.rootCause = String(body.rootCause || 'SIS key-switch returned to RUN, air-gap restored, golden logic verified').trim();
          inc.esig = esig;
          const cert = signCertificate(st, 'CSIN1', {
            type: 'CHEMSEC_INCIDENT_CLOSURE',
            incidentId: inc.id,
            facilityId: inc.facilityId,
            category: inc.category,
            nrcEpaNotifiedAt: inc.nrcEpaNotifiedAt,
            cisaCfatsNotifiedAt: inc.cisaCfatsNotifiedAt,
            esig,
          });
          inc.certificate = cert.token;
          appendAudit(st, {
            action: 'INCIDENT_CLOSED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: inc.chemRegion,
            resourceType: 'incident',
            resourceId: inc.id,
            summary: `Dual-control closed chemical cyber incident ${inc.id} with CSIN1 certificate`,
            details: { kid: cert.kid },
          });
          return { incident: inc, certificate: cert.token, kid: cert.kid, esig };
        });
        await notifyEvent('incident.closed', { incidentId: incId, facilityId: out.incident.facilityId }, out.incident.chemRegion);
        return sendJson(res, 200, out);
      }

      // SIS / DCS Vendors & Integrators
      if (method === 'GET' && pathname === '/api/vendors') {
        const actor = requireAuth(req, 'vendors:read');
        const vendors = (store.getState().sisVendors || []).filter((v) =>
          canAccessChemRegion(actor, v.chemRegion)
        );
        return sendJson(res, 200, { sisVendors: vendors });
      }

      if (method === 'POST' && pathname === '/api/vendors') {
        const actor = requireAuth(req, 'vendors:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => {
          const fac = getFacilityOrThrow(st, body.facilityId);
          requireRegionAccess(actor, fac.chemRegion);
          const vendor = {
            id: randomId('vnd'),
            facilityId: fac.id,
            chemRegion: fac.chemRegion,
            vendorName: String(body.vendorName || 'SIS Safety Integrator').trim(),
            productLine: String(body.productLine || 'Safety PLC / DCS Integration').trim(),
            iec61511Certified: Boolean(body.iec61511Certified),
            rbps12PersonnelVetted: Boolean(body.rbps12PersonnelVetted),
            signedFirmwarePolicy: Boolean(body.signedFirmwarePolicy),
            cisa24hAdvisorySla: Boolean(body.cisa24hAdvisorySla),
            status: 'PENDING_CISO',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.sisVendors.push(vendor);
          appendAudit(st, {
            action: 'SIS_VENDOR_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.chemRegion,
            resourceType: 'sis_vendor',
            resourceId: vendor.id,
            summary: `Registered SIS/DCS vendor "${vendor.vendorName}" (PENDING_CISO)`,
            details: { facilityId: fac.id },
          });
          return { vendor };
        });
        return sendJson(res, 201, created);
      }

      const vndApproveMatch = pathname.match(/^\/api\/vendors\/([^/]+)\/approve$/);
      if (method === 'POST' && vndApproveMatch) {
        const actor = requireAuth(req, 'vendors:approve');
        const vendorId = decodeURIComponent(vndApproveMatch[1]);
        const body = await readJsonBody(req);
        const out = store.mutate((st) => {
          const v = (st.sisVendors || []).find((x) => x.id === vendorId);
          if (!v) {
            const err = new Error(`SIS/DCS vendor "${vendorId}" not found`);
            err.status = 404;
            err.code = 'VENDOR_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, v.chemRegion);
          requireNotSelfApproval(actor, v.createdBy);
          const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'SIS_DCS_VENDOR_APPROVED', [
            'SIS_DCS_VENDOR_APPROVED',
          ]);
          v.status = 'APPROVED';
          v.approvedBy = actor.id;
          v.approvedAt = esig.signedAt;
          v.esig = esig;
          const cert = signCertificate(st, 'CSVN1', {
            type: 'CHEMSEC_SIS_VENDOR_APPROVAL',
            vendorId: v.id,
            vendorName: v.vendorName,
            facilityId: v.facilityId,
            esig,
          });
          v.certificate = cert.token;
          appendAudit(st, {
            action: 'SIS_VENDOR_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: v.chemRegion,
            resourceType: 'sis_vendor',
            resourceId: v.id,
            summary: `Dual-control approved SIS/DCS vendor "${v.vendorName}" with CSVN1 certificate`,
            details: { kid: cert.kid },
          });
          return { vendor: v, certificate: cert.token, kid: cert.kid, esig };
        });
        return sendJson(res, 200, out);
      }

      // DHS CFATS / EPA RMP Remediation Waivers (Non-Waivable Guard on CHEM-INC-1 & CHEM-INC-2)
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:read');
        const waivers = (store.getState().waivers || []).filter((w) =>
          canAccessChemRegion(actor, w.chemRegion)
        );
        return sendJson(res, 200, { waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:write');
        const body = await readJsonBody(req);
        const waivedRef = String(body.waivedRef || '').trim().toUpperCase();
        if (NON_WAIVABLE_CODES.has(waivedRef)) {
          return sendJson(res, 403, {
            error: `Statutory non-waivable chemical safety control "${waivedRef}" cannot be waived (15m NRC/24h CISA reporting & Hardwired ESD safe-state are mandatory)`,
            code: 'NON_WAIVABLE_CONTROL',
          });
        }
        const created = store.mutate((st) => {
          const fac = getFacilityOrThrow(st, body.facilityId);
          requireRegionAccess(actor, fac.chemRegion);
          const waiver = {
            id: randomId('wav'),
            facilityId: fac.id,
            chemRegion: fac.chemRegion,
            waivedRef,
            justification: String(body.justification || 'Compensating physical security & turnaround remediation schedule').trim(),
            expiresAt: body.expiresAt || new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString(),
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.waivers.push(waiver);
          appendAudit(st, {
            action: 'WAIVER_REQUESTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.chemRegion,
            resourceType: 'waiver',
            resourceId: waiver.id,
            summary: `Requested CFATS/RMP remediation waiver for ${waiver.waivedRef} on ${fac.id}`,
            details: { expiresAt: waiver.expiresAt },
          });
          return { waiver };
        });
        return sendJson(res, 201, created);
      }

      const wavApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && wavApproveMatch) {
        const actor = requireAuth(req, 'waivers:approve');
        const waiverId = decodeURIComponent(wavApproveMatch[1]);
        const body = await readJsonBody(req);
        const out = store.mutate((st) => {
          const w = (st.waivers || []).find((x) => x.id === waiverId);
          if (!w) {
            const err = new Error(`Waiver "${waiverId}" not found`);
            err.status = 404;
            err.code = 'WAIVER_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, w.chemRegion);
          requireNotSelfApproval(actor, w.createdBy);
          const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'CFATS_RMP_WAIVER_APPROVED', [
            'CFATS_RMP_WAIVER_APPROVED',
          ]);
          w.status = 'APPROVED';
          w.approvedBy = actor.id;
          w.approvedAt = esig.signedAt;
          w.esig = esig;
          const cert = signCertificate(st, 'CSWA1', {
            type: 'CHEMSEC_REMEDIATION_WAIVER',
            waiverId: w.id,
            facilityId: w.facilityId,
            waivedRef: w.waivedRef,
            expiresAt: w.expiresAt,
            esig,
          });
          w.certificate = cert.token;
          appendAudit(st, {
            action: 'WAIVER_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: w.chemRegion,
            resourceType: 'waiver',
            resourceId: w.id,
            summary: `Dual-control approved remediation waiver ${w.id} (${w.waivedRef}) with CSWA1 certificate`,
            details: { kid: cert.kid },
          });
          return { waiver: w, certificate: cert.token, kid: cert.kid, esig };
        });
        return sendJson(res, 200, out);
      }

      // Governance Reactor / SIS Change Freeze
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, 'governance:freeze');
        const body = await readJsonBody(req);
        const facilityId = body.facilityId || 'ALL';
        const out = store.mutate((st) => {
          let region = 'ALL';
          if (facilityId !== 'ALL') {
            const fac = getFacilityOrThrow(st, facilityId);
            requireRegionAccess(actor, fac.chemRegion);
            region = fac.chemRegion;
          }
          const freeze = {
            id: randomId('frz'),
            facilityId,
            chemRegion: region,
            reason: String(body.reason || 'Emergency DHS CISA CFATS / Reactor SIS Logic Freeze').trim(),
            active: true,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.freezes.push(freeze);
          appendAudit(st, {
            action: 'GOVERNANCE_FREEZE_ACTIVATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: region,
            resourceType: 'freeze',
            resourceId: freeze.id,
            summary: `Activated governance SIS change freeze for ${facilityId}: ${freeze.reason}`,
            details: {},
          });
          return { freeze };
        });
        await notifyEvent('governance.freeze', { facilityId, freezeId: out.freeze.id }, out.freeze.chemRegion);
        return sendJson(res, 201, out);
      }

      const unfreezeMatch = pathname.match(/^\/api\/governance\/freeze\/([^/]+)\/lift$/);
      if (method === 'POST' && unfreezeMatch) {
        const actor = requireAuth(req, 'governance:freeze');
        const freezeId = decodeURIComponent(unfreezeMatch[1]);
        const out = store.mutate((st) => {
          const f = (st.freezes || []).find((x) => x.id === freezeId);
          if (!f) {
            const err = new Error(`Freeze "${freezeId}" not found`);
            err.status = 404;
            err.code = 'FREEZE_NOT_FOUND';
            throw err;
          }
          f.active = false;
          f.liftedBy = actor.id;
          f.liftedAt = new Date().toISOString();
          appendAudit(st, {
            action: 'GOVERNANCE_FREEZE_LIFTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: f.chemRegion || 'ALL',
            resourceType: 'freeze',
            resourceId: f.id,
            summary: `Lifted governance SIS change freeze ${f.id}`,
            details: {},
          });
          return { freeze: f };
        });
        return sendJson(res, 200, out);
      }

      // Signed Complex Posture Radar (CSPR1)
      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, 'radar:run');
        const report = store.mutate((st) => {
          const r = runFacilityRadar(st, actor);
          appendAudit(st, {
            action: 'POSTURE_RADAR_EXECUTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: actor.regionScope || 'ALL',
            resourceType: 'radar',
            resourceId: r.kid,
            summary: `Executed ChemSecForge Posture Radar (${r.facilitiesPassed}/${r.totalFacilities} PASS, ${r.alertsCount} alerts)`,
            details: { totalExposureFormatted: r.totalExposureFormatted },
          });
          return r;
        });
        await notifyEvent('radar.completed', { alertsCount: report.alertsCount, totalExposureFormatted: report.totalExposureFormatted }, actor.regionScope || 'ALL');
        return sendJson(res, 200, report);
      }

      // 10-Year AES-256-GCM AAD CVI Evidence Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:read');
        const st = store.getState();
        const records = ((st.vault && st.vault.records) || [])
          .filter((r) => canAccessChemRegion(actor, r.chemRegion))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, {
          activeKekId: st.vault ? st.vault.activeKekId : null,
          records,
        });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:write');
        const body = await readJsonBody(req);
        const rec = store.mutate((st) => {
          let region = String(body.chemRegion || 'US_DHS_CFATS_GULF_COAST').toUpperCase();
          if (body.facilityId && body.facilityId !== 'global') {
            const fac = getFacilityOrThrow(st, body.facilityId);
            region = fac.chemRegion;
          }
          requireRegionAccess(actor, region);
          const meta = storeVaultDocument(st, { ...body, chemRegion: region }, actor);
          appendAudit(st, {
            action: 'CVI_VAULT_STORED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: region,
            resourceType: 'vault',
            resourceId: meta.id,
            summary: `Encrypted CVI vault document "${meta.title}" (10-yr AES-256-GCM AAD)`,
            details: { artifactType: meta.artifactType, sha256: meta.sha256 },
          });
          return meta;
        });
        return sendJson(res, 201, { record: rec });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, 'vault:rotate');
        const out = store.mutate((st) => {
          const rot = rotateVaultKek(st, actor);
          appendAudit(st, {
            action: 'VAULT_KEK_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'vault',
            resourceId: rot.newKekId,
            summary: `Rotated CVI Vault KEK to ${rot.newKekId} (${rot.rewrapped} DEKs re-wrapped)`,
            details: rot,
          });
          return rot;
        });
        return sendJson(res, 200, out);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'GET' && vaultDecryptMatch) {
        const actor = requireAuth(req, 'vault:decrypt');
        const recId = decodeURIComponent(vaultDecryptMatch[1]);
        const st = store.getState();
        const found = ((st.vault && st.vault.records) || []).find((r) => r.id === recId);
        if (found) requireRegionAccess(actor, found.chemRegion);
        const doc = decryptVaultDocument(st, recId);
        return sendJson(res, 200, { record: doc });
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, 'vault:hold');
        const recId = decodeURIComponent(vaultHoldMatch[1]);
        const body = await readJsonBody(req);
        const meta = store.mutate((st) => {
          const m = setVaultLegalHold(st, recId, body.hold !== false, body.reason);
          appendAudit(st, {
            action: m.legalHold ? 'VAULT_LEGAL_HOLD_SET' : 'VAULT_LEGAL_HOLD_RELEASED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: m.chemRegion,
            resourceType: 'vault',
            resourceId: m.id,
            summary: `${m.legalHold ? 'Placed' : 'Released'} DHS/EPA/CSB Legal Hold on ${m.id}`,
            details: { legalHold: m.legalHold },
          });
          return m;
        });
        return sendJson(res, 200, { record: meta });
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, 'vault:shred');
        const recId = decodeURIComponent(vaultShredMatch[1]);
        const body = await readJsonBody(req);
        const meta = store.mutate((st) => {
          const m = shredVaultDocument(st, recId, { overrideRetention: Boolean(body.overrideRetention) });
          appendAudit(st, {
            action: 'VAULT_CRYPTO_SHREDDED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: m.chemRegion,
            resourceType: 'vault',
            resourceId: m.id,
            summary: `Cryptographically shredded CVI vault record ${m.id}`,
            details: {},
          });
          return m;
        });
        return sendJson(res, 200, { record: meta });
      }

      // External Portal Admin Invites & Token Revocation
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const invites = (store.getState().portalInvites || [])
          .filter((i) => canAccessChemRegion(actor, i.chemRegion))
          .map(({ pinHash, ...rest }) => rest);
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => {
          const fac = getFacilityOrThrow(st, body.facilityId);
          requireRegionAccess(actor, fac.chemRegion);
          const invite = {
            id: randomId('inv'),
            inviteCode: String(body.inviteCode || `DHS-${randomId('cvi').slice(-6).toUpperCase()}`).trim(),
            pinHash: hashSecretPin(String(body.pin || '615119')),
            portalRole: String(body.portalRole || 'DHS_CFATS_INSPECTOR').toUpperCase(),
            organization: String(body.organization || 'DHS CISA / EPA Inspector').trim(),
            facilityId: fac.id,
            chemRegion: fac.chemRegion,
            status: 'ACTIVE',
            expiresAt: body.expiresAt || new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString(),
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.portalInvites.push(invite);
          appendAudit(st, {
            action: 'PORTAL_INVITE_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.chemRegion,
            resourceType: 'portal_invite',
            resourceId: invite.id,
            summary: `Created scoped external portal invite ${invite.inviteCode} for ${invite.organization}`,
            details: { facilityId: fac.id, portalRole: invite.portalRole },
          });
          const { pinHash, ...safe } = invite;
          return { invite: safe };
        });
        return sendJson(res, 201, created);
      }

      if (method === 'POST' && pathname === '/api/portal/revoke-token') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        const jti = String(body.jti || '').trim();
        if (!jti) return sendJson(res, 400, { error: 'jti required', code: 'MISSING_JTI' });
        store.mutate((st) => {
          if (!Array.isArray(st.revokedJtis)) st.revokedJtis = [];
          if (!st.revokedJtis.includes(jti)) st.revokedJtis.push(jti);
          appendAudit(st, {
            action: 'PORTAL_TOKEN_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'portal_token',
            resourceId: jti,
            summary: `Revoked external portal token JTI ${jti}`,
            details: {},
          });
        });
        return sendJson(res, 200, { revoked: true, jti });
      }

      // External Portal Login (Salted-Scrypt PIN -> CSXP1)
      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const code = String(body.inviteCode || '').trim();
        const pin = String(body.pin || '').trim();
        const st = store.getState();
        const invite = (st.portalInvites || []).find((i) => i.inviteCode === code && i.status === 'ACTIVE');
        if (!invite || !verifySecretPin(pin, invite.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid invite code or PIN', code: 'PORTAL_AUTH_FAILED' });
        }
        if (invite.expiresAt && new Date(invite.expiresAt).getTime() < Date.now()) {
          return sendJson(res, 401, { error: 'Portal invite expired', code: 'INVITE_EXPIRED' });
        }
        const signed = signPortalToken(st, {
          inviteId: invite.id,
          facilityId: invite.facilityId,
          portalRole: invite.portalRole,
          organization: invite.organization,
        });
        store.mutate((s) => {
          appendAudit(s, {
            action: 'PORTAL_LOGIN_SUCCESS',
            actorId: `portal:${invite.id}`,
            actorRole: invite.portalRole,
            regionScope: invite.chemRegion,
            resourceType: 'portal',
            resourceId: invite.facilityId,
            summary: `External portal authenticated for ${invite.organization}`,
            details: { jti: signed.payload.jti },
          });
        });
        return sendJson(res, 200, {
          token: signed.token,
          jti: signed.payload.jti,
          scope: {
            facilityId: invite.facilityId,
            portalRole: invite.portalRole,
            organization: invite.organization,
          },
        });
      }

      // External Portal Scoped Single-Facility Zero-Leakage Dossier
      if (method === 'GET' && pathname === '/api/portal/dossier') {
        const { payload } = requirePortalAuth(req);
        const st = store.getState();
        const fac = getFacilityOrThrow(st, payload.facilityId);
        const gate = evaluateFacilityGate(st, fac.id);
        const sisAssets = (st.sisAssets || [])
          .filter((a) => a.facilityId === fac.id)
          .map((a) => ({
            id: a.id,
            name: a.name,
            assetType: a.assetType,
            silLevel: a.silLevel,
            purdueLevel: a.purdueLevel,
            bpcsSisAirGapped: a.bpcsSisAirGapped,
            safetyPlcKeySwitchRunLocked: a.safetyPlcKeySwitchRunLocked,
            approvalStatus: a.approvalStatus,
          }));
        const phaReviews = (st.phaReviews || [])
          .filter((r) => r.facilityId === fac.id)
          .map((r) => ({
            id: r.id,
            stage: r.stage,
            title: r.title,
            rmpPhaAgeDays: r.rmpPhaAgeDays,
            unresolvedHighRiskLopaFindings: r.unresolvedHighRiskLopaFindings,
            status: r.status,
          }));
        return sendJson(res, 200, {
          portalRole: payload.portalRole,
          organization: payload.organization,
          facility: {
            id: fac.id,
            name: fac.name,
            operatorName: fac.operatorName,
            epaRmpFormatted: fac.epaRmpFormatted,
            primaryCoiCas: fac.primaryCoiCas,
            primaryCoiName: fac.primaryCoiName,
            cfatsTier: fac.cfatsTier,
            rmpProgramLevel: fac.rmpProgramLevel,
            chemRegion: fac.chemRegion,
          },
          gate: {
            decision: gate.decision,
            controlScorePct: gate.controlScorePct,
            controlsVerified: gate.controlsVerified,
            controlsTotal: gate.controlsTotal,
            blockersCount: gate.blockers.length,
          },
          sisAssets,
          phaReviews,
        });
      }

      // External Portal SIS / DCS Vendor Submission (always enters PENDING_CISO and blocks gate until Plant CISO approves!)
      if (method === 'POST' && pathname === '/api/portal/vendors') {
        const { payload } = requirePortalAuth(req);
        const body = await readJsonBody(req);
        const created = store.mutate((st) => {
          const fac = getFacilityOrThrow(st, payload.facilityId);
          const vendor = {
            id: randomId('vnd'),
            facilityId: fac.id,
            chemRegion: fac.chemRegion,
            vendorName: String(body.vendorName || payload.organization || 'External SIS Integrator').trim(),
            productLine: String(body.productLine || 'IEC 61511 Safety PLC / DCS Engineering').trim(),
            iec61511Certified: Boolean(body.iec61511Certified),
            rbps12PersonnelVetted: Boolean(body.rbps12PersonnelVetted),
            signedFirmwarePolicy: Boolean(body.signedFirmwarePolicy),
            cisa24hAdvisorySla: Boolean(body.cisa24hAdvisorySla),
            status: 'PENDING_CISO',
            submittedViaPortalInvite: payload.inviteId,
            createdBy: `portal:${payload.inviteId}`,
            createdAt: new Date().toISOString(),
          };
          st.sisVendors.push(vendor);
          appendAudit(st, {
            action: 'PORTAL_VENDOR_SUBMITTED',
            actorId: `portal:${payload.inviteId}`,
            actorRole: payload.portalRole,
            regionScope: fac.chemRegion,
            resourceType: 'sis_vendor',
            resourceId: vendor.id,
            summary: `External portal submitted SIS/DCS vendor ${vendor.vendorName} (PENDING_CISO)`,
            details: { facilityId: fac.id },
          });
          return { vendor };
        });
        return sendJson(res, 201, created);
      }

      // Webhooks (SSRF-Protected + Dual-Secret Rotation + Replay)
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, 'webhooks:read');
        return sendJson(res, 200, {
          webhooks: store.getState().webhooks || [],
          deliveries: store.getState().webhookDeliveries || [],
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, 'webhooks:write');
        const body = await readJsonBody(req);
        const hook = store.mutate((st) => {
          const h = createWebhook(st, body, { allowLoopback: allowLoopbackWebhooks });
          appendAudit(st, {
            action: 'WEBHOOK_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook',
            resourceId: h.id,
            summary: `Created ChemSecForge webhook "${h.name}"`,
            details: { url: h.url, events: h.events },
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
        const hook = store.mutate((st) => {
          const h = rotateWebhookSecret(st, whId, body.graceSeconds || 86400);
          appendAudit(st, {
            action: 'WEBHOOK_SECRET_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook',
            resourceId: h.id,
            summary: `Rotated dual-secret HMAC signing key for webhook ${h.id}`,
            details: {},
          });
          return h;
        });
        return sendJson(res, 200, { webhook: hook });
      }

      const delReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && delReplayMatch) {
        requireAuth(req, 'webhooks:write');
        const delId = decodeURIComponent(delReplayMatch[1]);
        const delivery = await replayDelivery(store.getState(), delId, {
          allowLoopback: allowLoopbackWebhooks,
        });
        store.save();
        return sendJson(res, 200, { delivery });
      }

      // Raw UTF-8 BOM Formula-Safe CSV Exports
      if (method === 'GET' && pathname === '/api/exports/sis-assets.csv') {
        const actor = requireAuth(req, 'exports:read');
        const csv = exportSisAssetsCsv(store.getState(), actor.regionScope);
        return sendText(res, 200, csv, 'text/csv; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
        const actor = requireAuth(req, 'exports:read');
        const csv = exportIncidentsCsv(store.getState(), actor.regionScope);
        return sendText(res, 200, csv, 'text/csv; charset=utf-8');
      }

      // Tamper-Evident SHA-256 Audit Log & Verification
      if (method === 'GET' && pathname === '/api/audit') {
        requireAuth(req, 'audit:read');
        return sendJson(res, 200, {
          auditLog: (store.getState().auditLog || []).slice(-200).reverse(),
        });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        requireAuth(req, 'audit:read');
        return sendJson(res, 200, verifyAuditChain(store.getState().auditLog || []));
      }

      // Ed25519 JWKS Key Rotation
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, 'keys:rotate');
        const out = store.mutate((st) => {
          const next = rotateSigningKey(st, actor);
          appendAudit(st, {
            action: 'ED25519_JWKS_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'signing_key',
            resourceId: next.kid,
            summary: `Rotated active Ed25519 signing key to ${next.kid} (previous retained in JWKS)`,
            details: { kid: next.kid },
          });
          return { activeKid: next.kid, jwks: getJwksDocument(st) };
        });
        return sendJson(res, 200, out);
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
      sendJson(res, 500, { error: err.message, code: 'UNHANDLED_ERROR' });
    });
  });

  return {
    server,
    store,
    sseHub,
    listen(port = Number(process.env.PORT || 3115), host = '127.0.0.1') {
      return new Promise((resolve) => {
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
  const port = Number(process.env.PORT || 3115);
  const app = createChemSecForgeServer({
    allowLoopbackWebhooks: process.env.ALLOW_LOOPBACK_WEBHOOKS === '1',
  });
  app.listen(port).then(({ url }) => {
    console.log(`ChemSecForge DHS CFATS / EPA RMP & IEC 61511 SIS Studio running at ${url}`);
  });
}

module.exports = { createChemSecForgeServer };
