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
  canAccessEpaRegion,
} = require('./security');
const {
  validateEpaPwsid,
  validateNpdesPermitId,
  classifyWaterUtilityScope,
  buildDefaultWaterControls,
  evaluateWaterOtAsset,
  evaluateSanitarySurveyOrRra,
  evaluateOtAccessOrPatch,
  evaluateWaterIncident,
} = require('./watersec-engine');
const {
  NON_WAIVABLE_CODES,
  evaluateUtilityGate,
  buildDistrictOverview,
  runUtilityRadar,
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
  buildEpaSanitaryDossierBundle,
  exportEpaDossierHtml,
  exportOtAssetsCsv,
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

function createWaterSecForgeServer(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'watersecforge-state.json');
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

  function requireRegionAccess(actor, epaRegion) {
    if (!canAccessEpaRegion(actor, epaRegion)) {
      const err = new Error(`Actor regionScope "${actor.regionScope}" cannot access "${epaRegion}"`);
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

  function getUtilityOrThrow(state, utilityId) {
    const util = (state.utilities || []).find((u) => u.id === utilityId);
    if (!util) {
      const err = new Error(`Water utility "${utilityId}" not found`);
      err.status = 404;
      err.code = 'UTILITY_NOT_FOUND';
      throw err;
    }
    return util;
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
          product: 'WaterSecForge',
          version: '1.0.0',
          standards: st.meta.standards,
          utilitiesCount: (st.utilities || []).length,
          timestamp: new Date().toISOString(),
        });
      }

      // Public JWKS Discovery
      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwksDocument(store.getState()));
      }

      // Zero-Leakage Public Posture Summary (used by widget.js)
      if (method === 'GET' && pathname === '/api/public/posture') {
        const ov = buildDistrictOverview(store.getState(), { regionScope: 'ALL' });
        return sendJson(res, 200, {
          product: 'WaterSecForge',
          totalUtilities: ov.totalUtilities,
          utilitiesPassed: ov.utilitiesPassed,
          utilitiesBlocked: ov.utilitiesBlocked,
          utilitiesFrozen: ov.utilitiesFrozen,
          totalOtAssets: ov.totalOtAssets,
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

      // District Overview & Exact BigInt Exposure
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, 'overview:read');
        return sendJson(res, 200, buildDistrictOverview(store.getState(), actor));
      }

      // Utilities CRUD + Gate + Certify + EPA Dossier
      if (method === 'GET' && pathname === '/api/utilities') {
        const actor = requireAuth(req, 'utilities:read');
        const st = store.getState();
        const items = (st.utilities || [])
          .filter((u) => canAccessEpaRegion(actor, u.epaRegion))
          .map((u) => ({
            ...u,
            gate: evaluateUtilityGate(st, u.id),
          }));
        return sendJson(res, 200, { utilities: items });
      }

      if (method === 'POST' && pathname === '/api/utilities') {
        const actor = requireAuth(req, 'utilities:write');
        const body = await readJsonBody(req);
        const pwsidRes = validateEpaPwsid(body.pwsid);
        if (!pwsidRes.valid) {
          return sendJson(res, 400, { error: pwsidRes.reason, code: 'INVALID_EPA_PWSID' });
        }
        let npdesNormalized = '';
        if (body.npdesPermitId) {
          const npdesRes = validateNpdesPermitId(body.npdesPermitId);
          if (!npdesRes.valid) {
            return sendJson(res, 400, { error: npdesRes.reason, code: 'INVALID_NPDES_PERMIT_ID' });
          }
          npdesNormalized = npdesRes.normalized;
        }
        const scope = classifyWaterUtilityScope(body);
        requireRegionAccess(actor, scope.epaRegion);

        const created = store.mutate((st) => {
          if ((st.utilities || []).some((u) => u.pwsid === pwsidRes.normalized)) {
            const err = new Error(`Water utility with PWSID "${pwsidRes.normalized}" already exists`);
            err.status = 409;
            err.code = 'DUPLICATE_PWSID';
            throw err;
          }
          const util = {
            id: randomId('util'),
            name: String(body.name || 'Municipal Water Utility').trim(),
            operatorName: String(body.operatorName || 'Water Authority').trim(),
            pwsid: pwsidRes.normalized,
            npdesPermitId: npdesNormalized,
            ...scope,
            rraCertRef: String(body.rraCertRef || `EPA-AWIA-${new Date().getUTCFullYear()}-${pwsidRes.normalized}`).trim(),
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.utilities.push(util);
          const ctrls = buildDefaultWaterControls(util.id, util.epaRegion, 'PENDING');
          st.controls.push(...ctrls);
          appendAudit(st, {
            action: 'UTILITY_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: util.epaRegion,
            resourceType: 'utility',
            resourceId: util.id,
            summary: `Registered water utility ${util.name} (${util.pwsid}) with 12 AWIA/Sanitary Survey controls`,
            details: { pwsid: util.pwsid, npdesPermitId: util.npdesPermitId, awiaTier: util.awiaTier },
          });
          return { utility: util, controls: ctrls };
        });

        await notifyEvent('utility.registered', { utilityId: created.utility.id, pwsid: created.utility.pwsid }, created.utility.epaRegion);
        return sendJson(res, 201, created);
      }

      // Utility sub-routes: /api/utilities/:id/gate | certify | epa-dossier | epa-dossier.html
      const utilMatch = pathname.match(/^\/api\/utilities\/([^/]+)\/(gate|certify|epa-dossier|epa-dossier\.html)$/);
      if (utilMatch) {
        const utilityId = decodeURIComponent(utilMatch[1]);
        const sub = utilMatch[2];

        if (method === 'GET' && sub === 'gate') {
          const actor = requireAuth(req, 'utilities:read');
          const st = store.getState();
          const util = getUtilityOrThrow(st, utilityId);
          requireRegionAccess(actor, util.epaRegion);
          return sendJson(res, 200, evaluateUtilityGate(st, utilityId));
        }

        if (method === 'POST' && sub === 'certify') {
          const actor = requireAuth(req, 'utilities:certify');
          const body = await readJsonBody(req);
          const st = store.getState();
          const util = getUtilityOrThrow(st, utilityId);
          requireRegionAccess(actor, util.epaRegion);
          const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
            'AWIA_SDWA_UTILITY_CERTIFIED',
          ]);
          const gate = evaluateUtilityGate(st, utilityId);
          if (gate.decision !== 'PASS') {
            return sendJson(res, 409, {
              error: `Cannot certify utility "${utilityId}" because gate decision is ${gate.decision}`,
              code: 'UTILITY_GATE_NOT_PASS',
              decision: gate.decision,
              blockers: gate.blockers,
            });
          }

          const certOut = store.mutate((state) => {
            const target = getUtilityOrThrow(state, utilityId);
            const cert = signCertificate(state, 'WSUT1', {
              utilityId: target.id,
              pwsid: target.pwsid,
              npdesPermitId: target.npdesPermitId,
              awiaTier: target.awiaTier,
              epaRegion: target.epaRegion,
              controlScorePct: gate.controlScorePct,
              certifiedBy: actor.id,
              esig,
              certifiedAt: new Date().toISOString(),
            });
            target.readinessCertificate = cert.token;
            target.certifiedAt = new Date().toISOString();
            target.certifiedBy = actor.id;
            appendAudit(state, {
              action: 'UTILITY_AWIA_CERTIFIED',
              actorId: actor.id,
              actorRole: actor.role,
              regionScope: target.epaRegion,
              resourceType: 'utility',
              resourceId: target.id,
              summary: `Issued Ed25519 WSUT1 AWIA/SDWA compliance certificate for ${target.name} (${target.pwsid})`,
              details: { kid: cert.kid, signatureMeaning: esig.signatureMeaning },
            });
            return { utility: target, certificate: cert.token, kid: cert.kid, esig };
          });

          await notifyEvent('utility.certified', { utilityId, pwsid: util.pwsid, kid: certOut.kid }, util.epaRegion);
          return sendJson(res, 200, certOut);
        }

        if (method === 'GET' && sub === 'epa-dossier') {
          const actor = requireAuth(req, 'exports:read');
          const st = store.getState();
          const util = getUtilityOrThrow(st, utilityId);
          requireRegionAccess(actor, util.epaRegion);
          return sendJson(res, 200, buildEpaSanitaryDossierBundle(st, utilityId));
        }

        if (method === 'GET' && sub === 'epa-dossier.html') {
          const actor = requireAuth(req, 'exports:read');
          const st = store.getState();
          const util = getUtilityOrThrow(st, utilityId);
          requireRegionAccess(actor, util.epaRegion);
          return sendText(res, 200, exportEpaDossierHtml(st, utilityId), 'text/html; charset=utf-8');
        }
      }

      // Controls
      if (method === 'GET' && pathname === '/api/controls') {
        const actor = requireAuth(req, 'controls:read');
        const utilityId = parsedUrl.searchParams.get('utilityId');
        const items = (store.getState().controls || []).filter(
          (c) =>
            canAccessEpaRegion(actor, c.epaRegion) &&
            (!utilityId || c.utilityId === utilityId)
        );
        return sendJson(res, 200, { controls: items });
      }

      const ctrlMatch = pathname.match(/^\/api\/controls\/([^/]+)$/);
      if (method === 'PATCH' && ctrlMatch) {
        const actor = requireAuth(req, 'controls:write');
        const controlId = decodeURIComponent(ctrlMatch[1]);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => {
          const ctrl = (st.controls || []).find((c) => c.id === controlId);
          if (!ctrl) {
            const err = new Error(`Control "${controlId}" not found`);
            err.status = 404;
            err.code = 'CONTROL_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, ctrl.epaRegion);
          const allowed = new Set(['PENDING', 'IN_PROGRESS', 'VERIFIED', 'FAILED']);
          if (body.status) {
            const nextStatus = String(body.status).toUpperCase();
            if (!allowed.has(nextStatus)) {
              const err = new Error(`Invalid control status "${nextStatus}"`);
              err.status = 400;
              err.code = 'INVALID_CONTROL_STATUS';
              throw err;
            }
            ctrl.status = nextStatus;
          }
          if (body.evidenceSummary !== undefined) {
            ctrl.evidenceSummary = String(body.evidenceSummary);
          }
          ctrl.updatedBy = actor.id;
          ctrl.updatedAt = new Date().toISOString();
          appendAudit(st, {
            action: 'CONTROL_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: ctrl.epaRegion,
            resourceType: 'control',
            resourceId: ctrl.id,
            summary: `Updated control ${ctrl.code} to ${ctrl.status}`,
            details: { utilityId: ctrl.utilityId, status: ctrl.status },
          });
          return ctrl;
        });
        return sendJson(res, 200, { control: updated });
      }

      // Water OT & Chemical-Dosing PLC Assets
      if (method === 'GET' && pathname === '/api/assets') {
        const actor = requireAuth(req, 'assets:read');
        const utilityId = parsedUrl.searchParams.get('utilityId');
        const items = (store.getState().otAssets || [])
          .filter((a) => canAccessEpaRegion(actor, a.epaRegion) && (!utilityId || a.utilityId === utilityId))
          .map((a) => ({ ...a, evaluation: evaluateWaterOtAsset(a) }));
        return sendJson(res, 200, { assets: items });
      }

      if (method === 'POST' && pathname === '/api/assets') {
        const actor = requireAuth(req, 'assets:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => {
          const util = getUtilityOrThrow(st, body.utilityId);
          requireRegionAccess(actor, util.epaRegion);
          const asset = {
            id: randomId('ot'),
            utilityId: util.id,
            epaRegion: util.epaRegion,
            name: String(body.name || 'Chemical-Dosing PLC').trim(),
            assetType: String(body.assetType || 'CHEMICAL_DOSING_PLC').toUpperCase(),
            vendorName: String(body.vendorName || 'Water SCADA OEM').trim(),
            purdueLevel: Number.isFinite(Number(body.purdueLevel)) ? Number(body.purdueLevel) : 1,
            controlsChemicalDosing: body.controlsChemicalDosing !== false,
            noDirectInternetExposure: Boolean(body.noDirectInternetExposure),
            defaultCredentialsEliminated: Boolean(body.defaultCredentialsEliminated),
            itOtSegmentedDmz: Boolean(body.itOtSegmentedDmz),
            phishingResistantMfa: Boolean(body.phishingResistantMfa),
            hardwareDosingInterlockVerified: Boolean(body.hardwareDosingInterlockVerified),
            passiveOtMonitoringActive: Boolean(body.passiveOtMonitoringActive),
            firmwareSha256: String(body.firmwareSha256 || '').trim(),
            approvalStatus: 'PENDING_CISO',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.otAssets.push(asset);
          appendAudit(st, {
            action: 'WATER_OT_ASSET_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: asset.epaRegion,
            resourceType: 'ot_asset',
            resourceId: asset.id,
            summary: `Registered Water OT asset ${asset.name} (${asset.assetType})`,
            details: { utilityId: asset.utilityId, controlsChemicalDosing: asset.controlsChemicalDosing },
          });
          return { asset, evaluation: evaluateWaterOtAsset(asset) };
        });
        return sendJson(res, 201, created);
      }

      const assetPatchMatch = pathname.match(/^\/api\/assets\/([^/]+)$/);
      if (method === 'PATCH' && assetPatchMatch) {
        const actor = requireAuth(req, 'assets:write');
        const assetId = decodeURIComponent(assetPatchMatch[1]);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => {
          const asset = (st.otAssets || []).find((a) => a.id === assetId);
          if (!asset) {
            const err = new Error(`Water OT asset "${assetId}" not found`);
            err.status = 404;
            err.code = 'ASSET_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, asset.epaRegion);
          const boolFields = [
            'controlsChemicalDosing',
            'noDirectInternetExposure',
            'defaultCredentialsEliminated',
            'itOtSegmentedDmz',
            'phishingResistantMfa',
            'hardwareDosingInterlockVerified',
            'passiveOtMonitoringActive',
          ];
          for (const f of boolFields) {
            if (body[f] !== undefined) asset[f] = Boolean(body[f]);
          }
          if (body.firmwareSha256 !== undefined) asset.firmwareSha256 = String(body.firmwareSha256).trim();
          if (body.vendorName !== undefined) asset.vendorName = String(body.vendorName).trim();
          asset.updatedAt = new Date().toISOString();
          return { asset, evaluation: evaluateWaterOtAsset(asset) };
        });
        return sendJson(res, 200, updated);
      }

      const assetApproveMatch = pathname.match(/^\/api\/assets\/([^/]+)\/approve$/);
      if (method === 'POST' && assetApproveMatch) {
        const actor = requireAuth(req, 'assets:approve');
        const assetId = decodeURIComponent(assetApproveMatch[1]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => {
          const asset = (st.otAssets || []).find((a) => a.id === assetId);
          if (!asset) {
            const err = new Error(`Water OT asset "${assetId}" not found`);
            err.status = 404;
            err.code = 'ASSET_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, asset.epaRegion);
          requireNotSelfApproval(actor, asset.createdBy);
          const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
            'CHEM_DOSING_PLC_INTERLOCK_APPROVED',
          ]);
          const preview = evaluateWaterOtAsset({ ...asset, approvalStatus: 'APPROVED' });
          if (!preview.compliant) {
            const err = new Error(`Cannot approve Water OT asset with open safety/segmentation gaps: ${preview.blockers.join('; ')}`);
            err.status = 409;
            err.code = 'ASSET_NOT_COMPLIANT';
            throw err;
          }
          asset.approvalStatus = 'APPROVED';
          asset.approvedBy = actor.id;
          asset.approvedAt = new Date().toISOString();
          asset.esig = esig;
          const cert = signCertificate(st, 'WSOT1', {
            assetId: asset.id,
            utilityId: asset.utilityId,
            assetType: asset.assetType,
            controlsChemicalDosing: asset.controlsChemicalDosing,
            hardwareDosingInterlockVerified: asset.hardwareDosingInterlockVerified,
            approvedBy: actor.id,
            esig,
          });
          asset.certificate = cert.token;
          appendAudit(st, {
            action: 'WATER_OT_ASSET_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: asset.epaRegion,
            resourceType: 'ot_asset',
            resourceId: asset.id,
            summary: `Dual-control approved Water OT asset ${asset.name} -> WSOT1`,
            details: { kid: cert.kid },
          });
          return { asset, certificate: cert.token, kid: cert.kid, evaluation: evaluateWaterOtAsset(asset) };
        });
        await notifyEvent('asset.approved', { assetId, utilityId: result.asset.utilityId }, result.asset.epaRegion);
        return sendJson(res, 200, result);
      }

      // AWIA 5-Year RRA / ERP & EPA 8-Category Sanitary Surveys
      if (method === 'GET' && pathname === '/api/surveys') {
        const actor = requireAuth(req, 'surveys:read');
        const utilityId = parsedUrl.searchParams.get('utilityId');
        const items = (store.getState().surveys || [])
          .filter((s) => canAccessEpaRegion(actor, s.epaRegion) && (!utilityId || s.utilityId === utilityId))
          .map((s) => ({ ...s, evaluation: evaluateSanitarySurveyOrRra(s) }));
        return sendJson(res, 200, { surveys: items });
      }

      if (method === 'POST' && pathname === '/api/surveys') {
        const actor = requireAuth(req, 'surveys:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => {
          const util = getUtilityOrThrow(st, body.utilityId);
          requireRegionAccess(actor, util.epaRegion);
          const survey = {
            id: randomId('srv'),
            utilityId: util.id,
            epaRegion: util.epaRegion,
            stage: String(body.stage || 'EPA_SANITARY_SURVEY_8CAT').toUpperCase(),
            title: String(body.title || 'EPA Sanitary Survey & AWIA RRA Review').trim(),
            rraAgeDays: Number.isFinite(Number(body.rraAgeDays)) ? Number(body.rraAgeDays) : 0,
            erpCertifiedWithin6Months: Boolean(body.erpCertifiedWithin6Months),
            significantDeficienciesCount: Math.max(0, Number(body.significantDeficienciesCount || 0)),
            minorFindingsCount: Math.max(0, Number(body.minorFindingsCount || 0)),
            manualChemicalAndValveOpVerified: Boolean(body.manualChemicalAndValveOpVerified),
            manualSwitchoverMinutes: Number.isFinite(Number(body.manualSwitchoverMinutes))
              ? Number(body.manualSwitchoverMinutes)
              : 20,
            offlineGoldenPlcBackupVerified: Boolean(body.offlineGoldenPlcBackupVerified),
            goldenPlcBackupSha256: String(body.goldenPlcBackupSha256 || '').trim(),
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.surveys.push(survey);
          appendAudit(st, {
            action: 'SANITARY_SURVEY_SUBMITTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: survey.epaRegion,
            resourceType: 'survey',
            resourceId: survey.id,
            summary: `Submitted ${survey.stage}: ${survey.title}`,
            details: { utilityId: survey.utilityId, rraAgeDays: survey.rraAgeDays },
          });
          return { survey, evaluation: evaluateSanitarySurveyOrRra(survey) };
        });
        return sendJson(res, 201, created);
      }

      const surveyApproveMatch = pathname.match(/^\/api\/surveys\/([^/]+)\/approve$/);
      if (method === 'POST' && surveyApproveMatch) {
        const actor = requireAuth(req, 'surveys:approve');
        const surveyId = decodeURIComponent(surveyApproveMatch[1]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => {
          const srv = (st.surveys || []).find((s) => s.id === surveyId);
          if (!srv) {
            const err = new Error(`Survey / RRA record "${surveyId}" not found`);
            err.status = 404;
            err.code = 'SURVEY_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, srv.epaRegion);
          requireNotSelfApproval(actor, srv.createdBy);
          const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
            'EPA_SANITARY_SURVEY_RRA_APPROVED',
          ]);
          const preview = evaluateSanitarySurveyOrRra({ ...srv, status: 'APPROVED' });
          if (!preview.ready) {
            const err = new Error(`Cannot approve Survey / RRA with unresolved blockers: ${preview.blockers.join('; ')}`);
            err.status = 409;
            err.code = 'SURVEY_NOT_READY';
            throw err;
          }
          srv.status = 'APPROVED';
          srv.approvedBy = actor.id;
          srv.approvedAt = new Date().toISOString();
          srv.esig = esig;
          const cert = signCertificate(st, 'WSSV1', {
            surveyId: srv.id,
            utilityId: srv.utilityId,
            stage: srv.stage,
            rraAgeDays: srv.rraAgeDays,
            approvedBy: actor.id,
            esig,
          });
          srv.certificate = cert.token;
          appendAudit(st, {
            action: 'SANITARY_SURVEY_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: srv.epaRegion,
            resourceType: 'survey',
            resourceId: srv.id,
            summary: `Dual-control approved ${srv.stage} (${srv.title}) -> WSSV1`,
            details: { kid: cert.kid },
          });
          return { survey: srv, certificate: cert.token, kid: cert.kid, evaluation: evaluateSanitarySurveyOrRra(srv) };
        });
        await notifyEvent('survey.approved', { surveyId, utilityId: result.survey.utilityId }, result.survey.epaRegion);
        return sendJson(res, 200, result);
      }

      // Integrator Remote Sessions & CISA KEV Water OT Patches
      if (method === 'GET' && pathname === '/api/access') {
        const actor = requireAuth(req, 'access:read');
        const utilityId = parsedUrl.searchParams.get('utilityId');
        const items = (store.getState().otAccessItems || [])
          .filter((m) => canAccessEpaRegion(actor, m.epaRegion) && (!utilityId || m.utilityId === utilityId))
          .map((m) => ({ ...m, evaluation: evaluateOtAccessOrPatch(m) }));
        return sendJson(res, 200, { items });
      }

      if (method === 'POST' && pathname === '/api/access') {
        const actor = requireAuth(req, 'access:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => {
          const util = getUtilityOrThrow(st, body.utilityId);
          requireRegionAccess(actor, util.epaRegion);
          const kind = String(body.kind || 'INTEGRATOR_REMOTE_SESSION').toUpperCase();
          const item = {
            id: randomId('acc'),
            utilityId: util.id,
            epaRegion: util.epaRegion,
            kind,
            title: String(body.title || 'Water OT Session / Patch').trim(),
            vendorName: String(body.vendorName || '').trim(),
            cveId: String(body.cveId || '').trim(),
            severity: String(body.severity || 'CRITICAL').toUpperCase(),
            discoveredAt: body.discoveredAt || new Date().toISOString(),
            expiresAt: body.expiresAt || new Date(Date.now() + 8 * 3600 * 1000).toISOString(),
            chiefOperatorAuthorized: Boolean(body.chiefOperatorAuthorized),
            mfaAndJumpHostRecorded: Boolean(body.mfaAndJumpHostRecorded),
            noSharedTeamviewerOrDirectPlc: Boolean(body.noSharedTeamviewerOrDirectPlc),
            compensatingControls: String(body.compensatingControls || '').trim(),
            status: 'OPEN',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.otAccessItems.push(item);
          appendAudit(st, {
            action: 'WATER_OT_ACCESS_OR_PATCH_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: item.epaRegion,
            resourceType: 'ot_access',
            resourceId: item.id,
            summary: `Created ${item.kind}: ${item.title}`,
            details: { utilityId: item.utilityId, kind: item.kind },
          });
          return { item, evaluation: evaluateOtAccessOrPatch(item) };
        });
        return sendJson(res, 201, created);
      }

      const accessApproveMatch = pathname.match(/^\/api\/access\/([^/]+)\/approve$/);
      if (method === 'POST' && accessApproveMatch) {
        const actor = requireAuth(req, 'access:approve');
        const itemId = decodeURIComponent(accessApproveMatch[1]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => {
          const item = (st.otAccessItems || []).find((m) => m.id === itemId);
          if (!item) {
            const err = new Error(`OT access/patch item "${itemId}" not found`);
            err.status = 404;
            err.code = 'ACCESS_ITEM_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, item.epaRegion);
          requireNotSelfApproval(actor, item.createdBy);
          const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
            'WATER_OT_ACCESS_PATCH_APPROVED',
          ]);
          if (body.compensatingControls !== undefined) {
            item.compensatingControls = String(body.compensatingControls).trim();
          }
          const targetStatus =
            item.kind === 'WATER_OT_PATCH'
              ? String(body.resolutionStatus || 'PATCHED').toUpperCase()
              : 'APPROVED';
          const preview = evaluateOtAccessOrPatch({ ...item, status: targetStatus });
          if (!preview.compliant) {
            const err = new Error(`Cannot approve ${item.kind}: ${preview.blockers.join('; ')}`);
            err.status = 409;
            err.code = 'ACCESS_OR_PATCH_NON_COMPLIANT';
            throw err;
          }
          item.status = targetStatus;
          item.approvedBy = actor.id;
          item.approvedAt = new Date().toISOString();
          item.esig = esig;
          const cert = signCertificate(st, 'WSAC1', {
            itemId: item.id,
            utilityId: item.utilityId,
            kind: item.kind,
            status: item.status,
            approvedBy: actor.id,
            esig,
          });
          item.certificate = cert.token;
          appendAudit(st, {
            action: 'WATER_OT_ACCESS_OR_PATCH_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: item.epaRegion,
            resourceType: 'ot_access',
            resourceId: item.id,
            summary: `Dual-control approved ${item.kind} (${item.status}) -> WSAC1`,
            details: { kid: cert.kid },
          });
          return { item, certificate: cert.token, kid: cert.kid, evaluation: evaluateOtAccessOrPatch(item) };
        });
        return sendJson(res, 200, result);
      }

      // 24-Hour CISA / EPA / WaterISAC & EU NIS2 Incidents
      if (method === 'GET' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:read');
        const utilityId = parsedUrl.searchParams.get('utilityId');
        const items = (store.getState().incidents || [])
          .filter((i) => canAccessEpaRegion(actor, i.epaRegion) && (!utilityId || i.utilityId === utilityId))
          .map((i) => ({ ...i, evaluation: evaluateWaterIncident(i) }));
        return sendJson(res, 200, { incidents: items });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => {
          const util = getUtilityOrThrow(st, body.utilityId);
          requireRegionAccess(actor, util.epaRegion);
          const inc = {
            id: randomId('inc'),
            utilityId: util.id,
            epaRegion: util.epaRegion,
            category: String(body.category || 'SCADA_HMI_REMOTE_INTRUSION').toUpperCase(),
            severity: String(body.severity || 'CRITICAL').toUpperCase(),
            status: 'OPEN',
            detectedAt: body.detectedAt || new Date().toISOString(),
            cisaWaterIsacNotifiedAt: body.cisaWaterIsacNotifiedAt || null,
            epaPrimacyNotifiedAt: body.epaPrimacyNotifiedAt || null,
            manualFallbackSafeWaterVerified: Boolean(body.manualFallbackSafeWaterVerified),
            summary: String(body.summary || '').trim(),
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.incidents.push(inc);
          appendAudit(st, {
            action: 'WATER_INCIDENT_OPENED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: inc.epaRegion,
            resourceType: 'incident',
            resourceId: inc.id,
            summary: `Opened ${inc.severity} water cyber incident (${inc.category})`,
            details: { utilityId: inc.utilityId },
          });
          return { incident: inc, evaluation: evaluateWaterIncident(inc) };
        });
        await notifyEvent('incident.opened', { incidentId: created.incident.id, utilityId: created.incident.utilityId }, created.incident.epaRegion);
        return sendJson(res, 201, created);
      }

      const incActionMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/(notify|close)$/);
      if (method === 'POST' && incActionMatch) {
        const incId = decodeURIComponent(incActionMatch[1]);
        const action = incActionMatch[2];

        if (action === 'notify') {
          const actor = requireAuth(req, 'incidents:write');
          const body = await readJsonBody(req);
          const updated = store.mutate((st) => {
            const inc = (st.incidents || []).find((i) => i.id === incId);
            if (!inc) {
              const err = new Error(`Incident "${incId}" not found`);
              err.status = 404;
              err.code = 'INCIDENT_NOT_FOUND';
              throw err;
            }
            requireRegionAccess(actor, inc.epaRegion);
            const nowIso = new Date().toISOString();
            if (body.cisaWaterIsacNotified !== false) inc.cisaWaterIsacNotifiedAt = nowIso;
            if (body.epaPrimacyNotified !== false) inc.epaPrimacyNotifiedAt = nowIso;
            if (body.manualFallbackSafeWaterVerified !== undefined) {
              inc.manualFallbackSafeWaterVerified = Boolean(body.manualFallbackSafeWaterVerified);
            }
            if (inc.status === 'OPEN') inc.status = 'CONTAINED';
            appendAudit(st, {
              action: 'WATER_INCIDENT_NOTIFIED',
              actorId: actor.id,
              actorRole: actor.role,
              regionScope: inc.epaRegion,
              resourceType: 'incident',
              resourceId: inc.id,
              summary: `Filed 24h CISA/WaterISAC & EPA Primacy notifications for ${inc.id}`,
              details: { status: inc.status },
            });
            return { incident: inc, evaluation: evaluateWaterIncident(inc) };
          });
          return sendJson(res, 200, updated);
        }

        if (action === 'close') {
          const actor = requireAuth(req, 'incidents:close');
          const body = await readJsonBody(req);
          const closed = store.mutate((st) => {
            const inc = (st.incidents || []).find((i) => i.id === incId);
            if (!inc) {
              const err = new Error(`Incident "${incId}" not found`);
              err.status = 404;
              err.code = 'INCIDENT_NOT_FOUND';
              throw err;
            }
            requireRegionAccess(actor, inc.epaRegion);
            requireNotSelfApproval(actor, inc.createdBy);
            const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
              'WATERISAC_CISA_24H_INCIDENT_CLOSED',
            ]);
            if (!inc.cisaWaterIsacNotifiedAt || !inc.epaPrimacyNotifiedAt) {
              const err = new Error('Cannot close water cyber incident before CISA/WaterISAC and EPA Primacy notifications are filed');
              err.status = 409;
              err.code = 'REGULATOR_NOTIFICATION_MISSING';
              throw err;
            }
            inc.status = 'CLOSED';
            inc.closedBy = actor.id;
            inc.closedAt = new Date().toISOString();
            inc.resolutionNotes = String(body.resolutionNotes || 'Verified potable water safety & SCADA containment').trim();
            inc.esig = esig;
            const cert = signCertificate(st, 'WSIN1', {
              incidentId: inc.id,
              utilityId: inc.utilityId,
              category: inc.category,
              closedBy: actor.id,
              esig,
            });
            inc.certificate = cert.token;
            appendAudit(st, {
              action: 'WATER_INCIDENT_CLOSED',
              actorId: actor.id,
              actorRole: actor.role,
              regionScope: inc.epaRegion,
              resourceType: 'incident',
              resourceId: inc.id,
              summary: `Dual-control closed incident ${inc.id} -> WSIN1`,
              details: { kid: cert.kid },
            });
            return { incident: inc, certificate: cert.token, kid: cert.kid };
          });
          await notifyEvent('incident.closed', { incidentId: incId, utilityId: closed.incident.utilityId }, closed.incident.epaRegion);
          return sendJson(res, 200, closed);
        }
      }

      // Water SCADA Integrators / Vendors
      if (method === 'GET' && pathname === '/api/integrators') {
        const actor = requireAuth(req, 'integrators:read');
        const items = (store.getState().scadaIntegrators || []).filter((v) =>
          canAccessEpaRegion(actor, v.epaRegion)
        );
        return sendJson(res, 200, { integrators: items });
      }

      if (method === 'POST' && pathname === '/api/integrators') {
        const actor = requireAuth(req, 'integrators:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => {
          const util = getUtilityOrThrow(st, body.utilityId);
          requireRegionAccess(actor, util.epaRegion);
          const integrator = {
            id: randomId('int'),
            utilityId: util.id,
            epaRegion: util.epaRegion,
            vendorName: String(body.vendorName || 'Water SCADA Integrator').trim(),
            productLine: String(body.productLine || 'SCADA / RTU Telemetry').trim(),
            awwaG430Compliant: Boolean(body.awwaG430Compliant),
            signedFirmwarePolicy: Boolean(body.signedFirmwarePolicy),
            waterIsac24hSla: Boolean(body.waterIsac24hSla),
            status: 'PENDING_CISO',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.scadaIntegrators.push(integrator);
          appendAudit(st, {
            action: 'SCADA_INTEGRATOR_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: integrator.epaRegion,
            resourceType: 'integrator',
            resourceId: integrator.id,
            summary: `Registered Water SCADA Integrator ${integrator.vendorName}`,
            details: { utilityId: integrator.utilityId },
          });
          return { integrator };
        });
        return sendJson(res, 201, created);
      }

      const intApproveMatch = pathname.match(/^\/api\/integrators\/([^/]+)\/approve$/);
      if (method === 'POST' && intApproveMatch) {
        const actor = requireAuth(req, 'integrators:approve');
        const intId = decodeURIComponent(intApproveMatch[1]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => {
          const v = (st.scadaIntegrators || []).find((x) => x.id === intId);
          if (!v) {
            const err = new Error(`Water SCADA integrator "${intId}" not found`);
            err.status = 404;
            err.code = 'INTEGRATOR_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, v.epaRegion);
          requireNotSelfApproval(actor, v.createdBy);
          const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
            'WATER_SCADA_INTEGRATOR_APPROVED',
          ]);
          v.status = 'APPROVED';
          v.approvedBy = actor.id;
          v.approvedAt = new Date().toISOString();
          v.esig = esig;
          const cert = signCertificate(st, 'WSVN1', {
            integratorId: v.id,
            vendorName: v.vendorName,
            utilityId: v.utilityId,
            approvedBy: actor.id,
            esig,
          });
          v.certificate = cert.token;
          appendAudit(st, {
            action: 'SCADA_INTEGRATOR_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: v.epaRegion,
            resourceType: 'integrator',
            resourceId: v.id,
            summary: `Approved Water SCADA Integrator ${v.vendorName} -> WSVN1`,
            details: { kid: cert.kid },
          });
          return { integrator: v, certificate: cert.token, kid: cert.kid };
        });
        return sendJson(res, 200, result);
      }

      // EPA Compliance Schedules / Waivers (Non-Waivable Guard on EPA-INC-1 & EPA-INC-2)
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:read');
        const items = (store.getState().waivers || []).filter((w) =>
          canAccessEpaRegion(actor, w.epaRegion)
        );
        return sendJson(res, 200, { waivers: items });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:write');
        const body = await readJsonBody(req);
        const waivedRef = String(body.waivedRef || '').trim().toUpperCase();
        if (NON_WAIVABLE_CODES.has(waivedRef)) {
          return sendJson(res, 403, {
            error: `Statutory water safety control "${waivedRef}" cannot be waived under EPA SDWA / CIRCIA / NIS2`,
            code: 'NON_WAIVABLE_CONTROL',
          });
        }
        const created = store.mutate((st) => {
          const util = getUtilityOrThrow(st, body.utilityId);
          requireRegionAccess(actor, util.epaRegion);
          const waiver = {
            id: randomId('wav'),
            utilityId: util.id,
            epaRegion: util.epaRegion,
            waivedRef,
            justification: String(body.justification || '').trim(),
            compensatingControls: String(body.compensatingControls || '').trim(),
            expiresAt: body.expiresAt || new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString(),
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.waivers.push(waiver);
          appendAudit(st, {
            action: 'EPA_WAIVER_REQUESTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: waiver.epaRegion,
            resourceType: 'waiver',
            resourceId: waiver.id,
            summary: `Requested EPA compliance schedule waiver for ${waiver.waivedRef}`,
            details: { utilityId: waiver.utilityId },
          });
          return { waiver };
        });
        return sendJson(res, 201, created);
      }

      const wavApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && wavApproveMatch) {
        const actor = requireAuth(req, 'waivers:approve');
        const wavId = decodeURIComponent(wavApproveMatch[1]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => {
          const w = (st.waivers || []).find((x) => x.id === wavId);
          if (!w) {
            const err = new Error(`Waiver "${wavId}" not found`);
            err.status = 404;
            err.code = 'WAIVER_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, w.epaRegion);
          requireNotSelfApproval(actor, w.createdBy);
          const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
            'EPA_COMPLIANCE_SCHEDULE_APPROVED',
          ]);
          w.status = 'APPROVED';
          w.approvedBy = actor.id;
          w.approvedAt = new Date().toISOString();
          w.esig = esig;
          const cert = signCertificate(st, 'WSWA1', {
            waiverId: w.id,
            utilityId: w.utilityId,
            waivedRef: w.waivedRef,
            expiresAt: w.expiresAt,
            approvedBy: actor.id,
            esig,
          });
          w.certificate = cert.token;
          appendAudit(st, {
            action: 'EPA_WAIVER_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: w.epaRegion,
            resourceType: 'waiver',
            resourceId: w.id,
            summary: `Approved EPA compliance schedule waiver ${w.waivedRef} -> WSWA1`,
            details: { kid: cert.kid },
          });
          return { waiver: w, certificate: cert.token, kid: cert.kid };
        });
        return sendJson(res, 200, result);
      }

      // Governance Freezes
      if (method === 'GET' && pathname === '/api/freezes') {
        requireAuth(req, 'overview:read');
        return sendJson(res, 200, { freezes: store.getState().freezes || [] });
      }

      if (method === 'POST' && pathname === '/api/freezes') {
        const actor = requireAuth(req, 'governance:freeze');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => {
          let region = 'ALL';
          if (body.utilityId && body.utilityId !== 'ALL') {
            const util = getUtilityOrThrow(st, body.utilityId);
            requireRegionAccess(actor, util.epaRegion);
            region = util.epaRegion;
          }
          const freeze = {
            id: randomId('frz'),
            utilityId: body.utilityId || 'ALL',
            epaRegion: region,
            reason: String(body.reason || 'CISA / EPA Emergency Water SCADA Directive Hold').trim(),
            active: true,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
            liftedAt: null,
          };
          st.freezes.unshift(freeze);
          appendAudit(st, {
            action: 'UTILITY_FREEZE_ACTIVATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: region,
            resourceType: 'freeze',
            resourceId: freeze.id,
            summary: `Activated governance freeze on ${freeze.utilityId}: ${freeze.reason}`,
            details: { utilityId: freeze.utilityId },
          });
          return { freeze };
        });
        await notifyEvent('freeze.activated', created.freeze, created.freeze.epaRegion);
        return sendJson(res, 201, created);
      }

      const freezeLiftMatch = pathname.match(/^\/api\/freezes\/([^/]+)\/lift$/);
      if (method === 'POST' && freezeLiftMatch) {
        const actor = requireAuth(req, 'governance:freeze');
        const frzId = decodeURIComponent(freezeLiftMatch[1]);
        const lifted = store.mutate((st) => {
          const frz = (st.freezes || []).find((f) => f.id === frzId);
          if (!frz) {
            const err = new Error(`Freeze "${frzId}" not found`);
            err.status = 404;
            err.code = 'FREEZE_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, frz.epaRegion);
          frz.active = false;
          frz.liftedBy = actor.id;
          frz.liftedAt = new Date().toISOString();
          appendAudit(st, {
            action: 'UTILITY_FREEZE_LIFTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: frz.epaRegion,
            resourceType: 'freeze',
            resourceId: frz.id,
            summary: `Lifted governance freeze on ${frz.utilityId}`,
            details: { utilityId: frz.utilityId },
          });
          return { freeze: frz };
        });
        await notifyEvent('freeze.lifted', lifted.freeze, lifted.freeze.epaRegion);
        return sendJson(res, 200, lifted);
      }

      // Utility Posture Radar -> WSPR1
      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, 'radar:run');
        await readJsonBody(req);
        const report = store.mutate((st) => {
          const r = runUtilityRadar(st, actor);
          appendAudit(st, {
            action: 'UTILITY_POSTURE_RADAR_RUN',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: r.regionScope,
            resourceType: 'radar',
            resourceId: r.kid,
            summary: `Ran Water Utility Posture Radar (${r.alertsCount} alerts, exposure ${r.totalExposureFormatted}) -> WSPR1`,
            details: { alertsCount: r.alertsCount },
          });
          return r;
        });
        await notifyEvent('radar.completed', { alertsCount: report.alertsCount, totalExposureFormatted: report.totalExposureFormatted }, report.regionScope);
        return sendJson(res, 200, report);
      }

      // 10-Year AES-256-GCM AAD Evidence Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:read');
        const records = ((store.getState().vault && store.getState().vault.records) || [])
          .filter((r) => canAccessEpaRegion(actor, r.epaRegion))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, {
          activeKekId: store.getState().vault ? store.getState().vault.activeKekId : null,
          records,
        });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:write');
        const body = await readJsonBody(req);
        const record = store.mutate((st) => {
          let epaRegion = String(body.epaRegion || 'EPA_REGION_4_SOUTHEAST').toUpperCase();
          if (body.utilityId && body.utilityId !== 'global') {
            const util = getUtilityOrThrow(st, body.utilityId);
            epaRegion = util.epaRegion;
          }
          requireRegionAccess(actor, epaRegion);
          const rec = storeVaultDocument(st, { ...body, epaRegion }, actor);
          appendAudit(st, {
            action: 'VAULT_DOCUMENT_STORED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: rec.epaRegion,
            resourceType: 'vault',
            resourceId: rec.id,
            summary: `Encrypted EPA Water evidence "${rec.title}" (10-yr retention floor)`,
            details: { artifactType: rec.artifactType, retentionMonths: rec.retentionMonths },
          });
          return rec;
        });
        return sendJson(res, 201, { record });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, 'vault:rotate');
        const resRot = store.mutate((st) => {
          const rot = rotateVaultKek(st, actor);
          appendAudit(st, {
            action: 'VAULT_KEK_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'vault',
            resourceId: rot.newKekId,
            summary: `Rotated AES-256-GCM Vault KEK (${rot.rewrapped} DEKs rewrapped)`,
            details: rot,
          });
          return rot;
        });
        return sendJson(res, 200, resRot);
      }

      const vaultActionMatch = pathname.match(/^\/api\/vault\/([^/]+)\/(decrypt|legal-hold|shred)$/);
      if (method === 'POST' && vaultActionMatch) {
        const docId = decodeURIComponent(vaultActionMatch[1]);
        const action = vaultActionMatch[2];

        if (action === 'decrypt') {
          const actor = requireAuth(req, 'vault:decrypt');
          const st = store.getState();
          const rec = ((st.vault && st.vault.records) || []).find((r) => r.id === docId);
          if (rec) requireRegionAccess(actor, rec.epaRegion);
          const dec = decryptVaultDocument(st, docId);
          return sendJson(res, 200, dec);
        }

        if (action === 'legal-hold') {
          const actor = requireAuth(req, 'vault:hold');
          const body = await readJsonBody(req);
          const meta = store.mutate((st) => {
            const rec = ((st.vault && st.vault.records) || []).find((r) => r.id === docId);
            if (rec) requireRegionAccess(actor, rec.epaRegion);
            const updated = setVaultLegalHold(st, docId, body.legalHold !== false, body.reason);
            appendAudit(st, {
              action: 'VAULT_LEGAL_HOLD_UPDATED',
              actorId: actor.id,
              actorRole: actor.role,
              regionScope: updated.epaRegion,
              resourceType: 'vault',
              resourceId: docId,
              summary: `Set legalHold=${updated.legalHold} on ${docId}`,
              details: { reason: updated.legalHoldReason },
            });
            return updated;
          });
          return sendJson(res, 200, { record: meta });
        }

        if (action === 'shred') {
          const actor = requireAuth(req, 'vault:shred');
          const body = await readJsonBody(req);
          const meta = store.mutate((st) => {
            const rec = ((st.vault && st.vault.records) || []).find((r) => r.id === docId);
            if (rec) requireRegionAccess(actor, rec.epaRegion);
            const shredded = shredVaultDocument(st, docId, { overrideRetention: Boolean(body.overrideRetention) });
            appendAudit(st, {
              action: 'VAULT_DOCUMENT_SHREDDED',
              actorId: actor.id,
              actorRole: actor.role,
              regionScope: shredded.epaRegion,
              resourceType: 'vault',
              resourceId: docId,
              summary: `Cryptographically shredded vault document ${docId}`,
              details: { overrideRetention: Boolean(body.overrideRetention) },
            });
            return shredded;
          });
          return sendJson(res, 200, { record: meta });
        }
      }

      // External Zero-Leakage State Primacy Agency / EPA Sanitary Surveyor / SCADA Integrator Portal
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const invites = (store.getState().portalInvites || [])
          .filter((i) => canAccessEpaRegion(actor, i.epaRegion))
          .map(({ pinHash, ...rest }) => rest);
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => {
          const util = getUtilityOrThrow(st, body.utilityId);
          requireRegionAccess(actor, util.epaRegion);
          const pin = String(body.pin || Math.floor(100000 + Math.random() * 900000));
          const inviteCode = String(body.inviteCode || `EPA-${randomId('inv').slice(-6).toUpperCase()}`).trim().toUpperCase();
          const invite = {
            id: randomId('inv'),
            inviteCode,
            pinHash: hashSecretPin(pin),
            portalRole: String(body.portalRole || 'STATE_PRIMACY_INSPECTOR').toUpperCase(),
            organization: String(body.organization || 'State Primacy Agency / SCADA Integrator').trim(),
            utilityId: util.id,
            epaRegion: util.epaRegion,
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
            regionScope: invite.epaRegion,
            resourceType: 'portal_invite',
            resourceId: invite.id,
            summary: `Created scoped external portal invite ${invite.inviteCode} for ${invite.organization}`,
            details: { utilityId: invite.utilityId, portalRole: invite.portalRole },
          });
          const { pinHash, ...safeInvite } = invite;
          return { invite: safeInvite, pin };
        });
        return sendJson(res, 201, created);
      }

      const inviteRevokeMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && inviteRevokeMatch) {
        const actor = requireAuth(req, 'portal:admin');
        const inviteId = decodeURIComponent(inviteRevokeMatch[1]);
        const revoked = store.mutate((st) => {
          const inv = (st.portalInvites || []).find((i) => i.id === inviteId);
          if (!inv) {
            const err = new Error(`Portal invite "${inviteId}" not found`);
            err.status = 404;
            err.code = 'INVITE_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, inv.epaRegion);
          inv.status = 'REVOKED';
          inv.revokedBy = actor.id;
          inv.revokedAt = new Date().toISOString();
          appendAudit(st, {
            action: 'PORTAL_INVITE_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: inv.epaRegion,
            resourceType: 'portal_invite',
            resourceId: inv.id,
            summary: `Revoked external portal invite ${inv.inviteCode}`,
            details: {},
          });
          const { pinHash, ...safe } = inv;
          return { invite: safe };
        });
        return sendJson(res, 200, revoked);
      }

      if (method === 'POST' && pathname === '/api/portal/tokens/revoke') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        if (!body.jti) {
          return sendJson(res, 400, { error: 'jti required', code: 'MISSING_JTI' });
        }
        store.mutate((st) => {
          if (!Array.isArray(st.revokedJtis)) st.revokedJtis = [];
          if (!st.revokedJtis.includes(body.jti)) st.revokedJtis.push(body.jti);
          appendAudit(st, {
            action: 'PORTAL_TOKEN_JTI_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'portal_token',
            resourceId: body.jti,
            summary: `Immediately revoked external portal token JTI ${body.jti}`,
            details: {},
          });
        });
        return sendJson(res, 200, { revoked: true, jti: body.jti });
      }

      // External Portal Login (Salted-Scrypt PIN -> WSXP1)
      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const st = store.getState();
        const code = String(body.inviteCode || '').trim().toUpperCase();
        const inv = (st.portalInvites || []).find((i) => i.inviteCode === code);
        if (!inv || inv.status !== 'ACTIVE' || (inv.expiresAt && new Date(inv.expiresAt).getTime() < Date.now())) {
          return sendJson(res, 401, { error: 'Invalid, expired, or revoked invite code', code: 'PORTAL_AUTH_FAILED' });
        }
        if (!verifySecretPin(body.pin, inv.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid portal PIN', code: 'PORTAL_AUTH_FAILED' });
        }
        const signed = signPortalToken(st, {
          inviteId: inv.id,
          inviteCode: inv.inviteCode,
          portalRole: inv.portalRole,
          organization: inv.organization,
          utilityId: inv.utilityId,
          epaRegion: inv.epaRegion,
        });
        return sendJson(res, 200, {
          token: signed.token,
          jti: signed.payload.jti,
          expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
          scope: {
            utilityId: inv.utilityId,
            portalRole: inv.portalRole,
            organization: inv.organization,
          },
        });
      }

      // External Portal Scoped Zero-Leakage Dossier
      if (method === 'GET' && pathname === '/api/portal/dossier') {
        const { payload } = requirePortalAuth(req);
        const st = store.getState();
        const util = getUtilityOrThrow(st, payload.utilityId);
        const gate = evaluateUtilityGate(st, util.id);
        const otAssets = (st.otAssets || [])
          .filter((a) => a.utilityId === util.id)
          .map((a) => ({
            id: a.id,
            name: a.name,
            assetType: a.assetType,
            purdueLevel: a.purdueLevel,
            controlsChemicalDosing: a.controlsChemicalDosing,
            hardwareDosingInterlockVerified: a.hardwareDosingInterlockVerified,
            approvalStatus: a.approvalStatus,
          }));
        const surveys = (st.surveys || [])
          .filter((s) => s.utilityId === util.id)
          .map((s) => ({
            id: s.id,
            stage: s.stage,
            title: s.title,
            rraAgeDays: s.rraAgeDays,
            significantDeficienciesCount: s.significantDeficienciesCount,
            status: s.status,
          }));
        return sendJson(res, 200, {
          portalRole: payload.portalRole,
          organization: payload.organization,
          utility: {
            id: util.id,
            name: util.name,
            operatorName: util.operatorName,
            pwsid: util.pwsid,
            npdesPermitId: util.npdesPermitId,
            awiaTier: util.awiaTier,
            populationServed: util.populationServed,
            epaRegion: util.epaRegion,
          },
          gate: {
            decision: gate.decision,
            controlScorePct: gate.controlScorePct,
            controlsVerified: gate.controlsVerified,
            controlsTotal: gate.controlsTotal,
            blockersCount: gate.blockers.length,
          },
          otAssets,
          surveys,
        });
      }

      // External Portal SCADA Integrator Submission (always enters PENDING_CISO and blocks gate until Utility CISO approves!)
      if (method === 'POST' && pathname === '/api/portal/integrators') {
        const { payload } = requirePortalAuth(req);
        const body = await readJsonBody(req);
        const created = store.mutate((st) => {
          const util = getUtilityOrThrow(st, payload.utilityId);
          const integrator = {
            id: randomId('int'),
            utilityId: util.id,
            epaRegion: util.epaRegion,
            vendorName: String(body.vendorName || payload.organization || 'External Water SCADA Integrator').trim(),
            productLine: String(body.productLine || 'Water Telemetry / PLC Maintenance').trim(),
            awwaG430Compliant: Boolean(body.awwaG430Compliant),
            signedFirmwarePolicy: Boolean(body.signedFirmwarePolicy),
            waterIsac24hSla: Boolean(body.waterIsac24hSla),
            status: 'PENDING_CISO',
            submittedViaPortalInvite: payload.inviteId,
            createdBy: `portal:${payload.inviteId}`,
            createdAt: new Date().toISOString(),
          };
          st.scadaIntegrators.push(integrator);
          appendAudit(st, {
            action: 'PORTAL_INTEGRATOR_SUBMITTED',
            actorId: `portal:${payload.inviteId}`,
            actorRole: payload.portalRole,
            regionScope: util.epaRegion,
            resourceType: 'integrator',
            resourceId: integrator.id,
            summary: `External portal submitted Water SCADA integrator ${integrator.vendorName} (PENDING_CISO)`,
            details: { utilityId: util.id },
          });
          return { integrator };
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
            summary: `Created WaterSecForge webhook "${h.name}"`,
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
      if (method === 'GET' && pathname === '/api/exports/assets.csv') {
        const actor = requireAuth(req, 'exports:read');
        const csv = exportOtAssetsCsv(store.getState(), actor.regionScope);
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
    listen(port = Number(process.env.PORT || 3114), host = '127.0.0.1') {
      return new Promise((resolve) => {
        server.listen(port, host, () => {
          const addr = server.address();
          resolve({ port: addr.port, host: addr.address, url: `http://${addr.address}:${addr.port}` });
        });
      });
    },
    close() {
      sseHub.closeAll();
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3114);
  const app = createWaterSecForgeServer({
    allowLoopbackWebhooks: process.env.ALLOW_LOOPBACK_WEBHOOKS === '1',
  });
  app.listen(port).then(({ url }) => {
    console.log(`WaterSecForge EPA AWIA §2013 / SDWA & EU NIS2 Water SCADA Studio running at ${url}`);
  });
}

module.exports = { createWaterSecForgeServer };
