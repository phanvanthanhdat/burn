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
  canAccessNuclearRegion,
} = require('./security');
const {
  validateNrcDocket,
  validateIaeaPrisId,
  validateLicenseNumber,
  classifyNuclearFacilityScope,
  buildDefaultNuclearControls,
  evaluateCdaAsset,
  evaluateCspAudit,
  evaluatePmmdOrChangeItem,
  evaluateNuclearIncident,
} = require('./nucsec-engine');
const {
  NON_WAIVABLE_CODES,
  evaluateFacilityGate,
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
  buildNuclearDossierBundle,
  exportNuclearDossierHtml,
  exportCdaAssetsCsv,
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

function createNucSecForgeServer(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'nucsecforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  function requireAuth(req, permission, parsedUrl) {
    const apiKey =
      req.headers['x-api-key'] ||
      (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
        ? req.headers.authorization.slice(7).trim()
        : '') ||
      (parsedUrl && parsedUrl.searchParams.get('apiKey')) ||
      '';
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

  function requireRegionAccess(actor, nuclearRegion) {
    if (!canAccessNuclearRegion(actor, nuclearRegion)) {
      const err = new Error(`Actor regionScope "${actor.regionScope}" cannot access "${nuclearRegion}"`);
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
      const err = new Error(`Nuclear facility "${facilityId}" not found`);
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
    const safeRel =
      relPath === '/' ? 'index.html' : relPath === '/portal' ? 'portal.html' : relPath.replace(/^\/+/, '');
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
      // 1. Static Studio / Portal / Widget Assets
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

      // 2. Public Health, JWKS, Posture Widget & Authoritative Nuclear Validators
      if (method === 'GET' && pathname === '/health') {
        const state = store.getState();
        return sendJson(res, 200, {
          ok: true,
          product: 'NucSecForge',
          version: '1.0.0',
          standards: state.meta.standards,
          facilitiesCount: (state.facilities || []).length,
          auditChain: verifyAuditChain(state.auditLog || []),
          ts: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwksDocument(store.getState()));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const ov = buildFleetOverview(store.getState(), { regionScope: 'ALL' });
        return sendJson(res, 200, {
          product: 'NucSecForge',
          totalFacilities: ov.totalFacilities,
          facilitiesPassed: ov.facilitiesPassed,
          facilitiesBlocked: ov.facilitiesBlocked,
          facilitiesFrozen: ov.facilitiesFrozen,
          totalCdaAssets: ov.totalCdaAssets,
          totalReactorUnits: ov.totalReactorUnits,
          generatedAt: ov.generatedAt,
        });
      }

      if (method === 'POST' && pathname === '/api/validators/docket') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateNrcDocket(body.docket || body.value));
      }

      if (method === 'POST' && pathname === '/api/validators/pris') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateIaeaPrisId(body.prisId || body.value));
      }

      if (method === 'POST' && pathname === '/api/validators/license') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateLicenseNumber(body.licenseNumber || body.value));
      }

      // 3. Authenticated Identity, Overview & Ed25519 Key Rotation
      if (method === 'GET' && pathname === '/api/me') {
        const actor = requireAuth(req, 'overview:read');
        return sendJson(res, 200, {
          id: actor.id,
          name: actor.name,
          role: actor.role,
          regionScope: actor.regionScope,
          hasEsigPin: Boolean(actor.esigPinHash),
        });
      }

      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, 'overview:read');
        return sendJson(res, 200, buildFleetOverview(store.getState(), actor));
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, 'keys:rotate');
        const next = store.mutate((state) => {
          const rec = rotateSigningKey(state, actor);
          appendAudit(state, {
            action: 'ED25519_SIGNING_KEY_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            resourceType: 'jwks',
            resourceId: rec.kid,
            summary: `Rotated Ed25519 signing key to ${rec.kid}`,
          });
          return rec;
        });
        await notifyEvent('keys.rotated', { kid: next.kid, rotatedBy: actor.id });
        return sendJson(res, 200, { kid: next.kid, jwks: getJwksDocument(store.getState()) });
      }

      // 4. Nuclear Facilities Registry, Gate, Certification & Dossiers
      if (method === 'GET' && pathname === '/api/facilities') {
        const actor = requireAuth(req, 'facilities:read');
        const state = store.getState();
        const list = (state.facilities || [])
          .filter((f) => canAccessNuclearRegion(actor, f.nuclearRegion))
          .map((f) => ({ ...f, gate: evaluateFacilityGate(state, f.id) }));
        return sendJson(res, 200, { facilities: list });
      }

      if (method === 'POST' && pathname === '/api/facilities') {
        const actor = requireAuth(req, 'facilities:write');
        const body = await readJsonBody(req);
        const docketCheck = validateNrcDocket(body.nrcDocket);
        if (!docketCheck.valid) {
          return sendJson(res, 400, { error: docketCheck.reason, code: 'INVALID_NRC_DOCKET' });
        }
        const prisCheck = validateIaeaPrisId(body.iaeaPrisId);
        if (!prisCheck.valid) {
          return sendJson(res, 400, { error: prisCheck.reason, code: 'INVALID_IAEA_PRIS_ID' });
        }
        const licCheck = validateLicenseNumber(body.licenseNumber);
        if (!licCheck.valid) {
          return sendJson(res, 400, { error: licCheck.reason, code: 'INVALID_LICENSE_NUMBER' });
        }

        const scope = classifyNuclearFacilityScope(body);
        requireRegionAccess(actor, scope.nuclearRegion);

        const created = store.mutate((state) => {
          const id = body.id ? String(body.id).trim() : randomId('fac');
          if ((state.facilities || []).some((f) => f.id === id)) {
            const err = new Error(`Facility "${id}" already exists`);
            err.status = 409;
            err.code = 'DUPLICATE_FACILITY';
            throw err;
          }
          const fac = {
            id,
            name: String(body.name || 'Unnamed Nuclear Generating Station').trim(),
            operatorName: String(body.operatorName || 'Licensed Nuclear Utility').trim(),
            nrcDocket: docketCheck.normalized,
            nrcDocketFormatted: docketCheck.formatted,
            cfrPart: docketCheck.cfrPart,
            iaeaPrisId: prisCheck.normalized,
            licenseNumber: licCheck.normalized,
            ...scope,
            cspPlanRef: String(body.cspPlanRef || `NRC-CSP-${docketCheck.normalized}`).trim(),
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          state.facilities.push(fac);
          const initStatus = body.initialControlStatus === 'VERIFIED' ? 'VERIFIED' : 'NOT_STARTED';
          const ctrls = buildDefaultNuclearControls(fac.id, fac.nuclearRegion, initStatus);
          state.controls.push(...ctrls);
          appendAudit(state, {
            action: 'FACILITY_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.nuclearRegion,
            resourceType: 'facility',
            resourceId: fac.id,
            summary: `Registered nuclear facility ${fac.name} (Docket ${fac.nrcDocketFormatted}, PRIS ${fac.iaeaPrisId})`,
            details: { cspTier: fac.cspTier, licenseNumber: fac.licenseNumber },
          });
          return fac;
        });

        await notifyEvent('facility.created', { facilityId: created.id, nrcDocket: created.nrcDocket }, created.nuclearRegion);
        return sendJson(res, 201, { facility: created, gate: evaluateFacilityGate(store.getState(), created.id) });
      }

      const facGateMatch = pathname.match(/^\/api\/facilities\/([^/]+)\/gate$/);
      if (method === 'GET' && facGateMatch) {
        const actor = requireAuth(req, 'facilities:read');
        const facilityId = decodeURIComponent(facGateMatch[1]);
        const state = store.getState();
        const fac = getFacilityOrThrow(state, facilityId);
        requireRegionAccess(actor, fac.nuclearRegion);
        return sendJson(res, 200, evaluateFacilityGate(state, facilityId));
      }

      const facCertMatch = pathname.match(/^\/api\/facilities\/([^/]+)\/certify$/);
      if (method === 'POST' && facCertMatch) {
        const actor = requireAuth(req, 'facilities:certify');
        const facilityId = decodeURIComponent(facCertMatch[1]);
        const body = await readJsonBody(req);
        const state = store.getState();
        const fac = getFacilityOrThrow(state, facilityId);
        requireRegionAccess(actor, fac.nuclearRegion);
        requireNotSelfApproval(actor, fac.createdBy);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'NRC_CSP_FACILITY_CERTIFIED',
        ]);
        const gate = evaluateFacilityGate(state, facilityId);
        if (gate.decision !== 'PASS') {
          return sendJson(res, gate.decision === 'FROZEN' ? 423 : 409, {
            error: `Cannot certify nuclear facility "${facilityId}" while gate decision is ${gate.decision}`,
            code: gate.decision === 'FROZEN' ? 'FACILITY_FROZEN' : 'FACILITY_GATE_BLOCKED',
            gate,
          });
        }
        const cert = store.mutate((st) => {
          const target = getFacilityOrThrow(st, facilityId);
          const signed = signCertificate(st, 'NSFC1', {
            facilityId: target.id,
            nrcDocket: target.nrcDocket,
            iaeaPrisId: target.iaeaPrisId,
            licenseNumber: target.licenseNumber,
            cspTier: target.cspTier,
            controlScorePct: gate.controlScorePct,
            esig,
          });
          target.certifiedAt = new Date().toISOString();
          target.certifiedBy = actor.id;
          target.certificate = signed.token;
          appendAudit(st, {
            action: 'FACILITY_CSP_CERTIFIED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.nuclearRegion,
            resourceType: 'facility',
            resourceId: target.id,
            summary: `Sealed Ed25519 NSFC1 Nuclear CSP Readiness Certificate for ${target.name}`,
          });
          return signed;
        });
        await notifyEvent('facility.certified', { facilityId, kid: cert.kid }, fac.nuclearRegion);
        return sendJson(res, 200, { facilityId, certificate: cert.token, kid: cert.kid, esig, gate });
      }

      const facDossierMatch = pathname.match(/^\/api\/facilities\/([^/]+)\/dossier$/);
      if (method === 'GET' && facDossierMatch) {
        const actor = requireAuth(req, 'exports:read');
        const facilityId = decodeURIComponent(facDossierMatch[1]);
        const state = store.getState();
        const fac = getFacilityOrThrow(state, facilityId);
        requireRegionAccess(actor, fac.nuclearRegion);
        return sendJson(res, 200, buildNuclearDossierBundle(state, facilityId));
      }

      const facDossierHtmlMatch = pathname.match(/^\/api\/facilities\/([^/]+)\/dossier\.html$/);
      if (method === 'GET' && facDossierHtmlMatch) {
        const actor = requireAuth(req, 'exports:read');
        const facilityId = decodeURIComponent(facDossierHtmlMatch[1]);
        const state = store.getState();
        const fac = getFacilityOrThrow(state, facilityId);
        requireRegionAccess(actor, fac.nuclearRegion);
        return sendText(res, 200, exportNuclearDossierHtml(state, facilityId), 'text/html; charset=utf-8');
      }

      // 5. 12 Mandatory Nuclear CSP Controls
      if (method === 'GET' && pathname === '/api/controls') {
        const actor = requireAuth(req, 'controls:read');
        const facilityId = parsedUrl.searchParams.get('facilityId');
        const list = (store.getState().controls || []).filter(
          (c) => canAccessNuclearRegion(actor, c.nuclearRegion) && (!facilityId || c.facilityId === facilityId)
        );
        return sendJson(res, 200, { controls: list });
      }

      const ctrlMatch = pathname.match(/^\/api\/controls\/([^/]+)$/);
      if (method === 'PATCH' && ctrlMatch) {
        const actor = requireAuth(req, 'controls:write');
        const controlId = decodeURIComponent(ctrlMatch[1]);
        const body = await readJsonBody(req);
        const allowedStatuses = new Set(['NOT_STARTED', 'IN_PROGRESS', 'VERIFIED', 'FAILED']);
        const nextStatus = String(body.status || '').toUpperCase();
        if (!allowedStatuses.has(nextStatus)) {
          return sendJson(res, 400, { error: 'Invalid control status', code: 'INVALID_STATUS' });
        }
        const updated = store.mutate((state) => {
          const ctrl = (state.controls || []).find((c) => c.id === controlId);
          if (!ctrl) {
            const err = new Error(`Control "${controlId}" not found`);
            err.status = 404;
            err.code = 'CONTROL_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, ctrl.nuclearRegion);
          ctrl.status = nextStatus;
          if (body.evidenceSummary !== undefined) ctrl.evidenceSummary = String(body.evidenceSummary);
          ctrl.updatedBy = actor.id;
          ctrl.updatedAt = new Date().toISOString();
          appendAudit(state, {
            action: 'CONTROL_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: ctrl.nuclearRegion,
            resourceType: 'control',
            resourceId: ctrl.id,
            summary: `Updated control ${ctrl.code} to ${ctrl.status}`,
          });
          return ctrl;
        });
        await notifyEvent('control.updated', { controlId: updated.id, status: updated.status }, updated.nuclearRegion);
        return sendJson(res, 200, { control: updated });
      }

      // 6. Critical Digital Assets (CDAs) & 5-Level DCSA Data-Diode Gate
      if (method === 'GET' && pathname === '/api/cdas') {
        const actor = requireAuth(req, 'cdas:read');
        const facilityId = parsedUrl.searchParams.get('facilityId');
        const list = (store.getState().cdaAssets || [])
          .filter((a) => canAccessNuclearRegion(actor, a.nuclearRegion) && (!facilityId || a.facilityId === facilityId))
          .map((a) => ({ ...a, evaluation: evaluateCdaAsset(a) }));
        return sendJson(res, 200, { cdaAssets: list });
      }

      if (method === 'POST' && pathname === '/api/cdas') {
        const actor = requireAuth(req, 'cdas:write');
        const body = await readJsonBody(req);
        const state = store.getState();
        const fac = getFacilityOrThrow(state, body.facilityId);
        requireRegionAccess(actor, fac.nuclearRegion);
        const created = store.mutate((st) => {
          const cda = {
            id: randomId('cda'),
            facilityId: fac.id,
            nuclearRegion: fac.nuclearRegion,
            name: String(body.name || 'Unnamed Critical Digital Asset').trim(),
            dcsaLevel: String(body.dcsaLevel || 'LEVEL_4_SAFETY_EP').toUpperCase(),
            ssepFunction: String(body.ssepFunction || 'SAFETY_CLASS_1E').toUpperCase(),
            vendorName: String(body.vendorName || 'Qualified Nuclear I&C Vendor').trim(),
            hardwareDataDiodeEnforced: Boolean(body.hardwareDataDiodeEnforced),
            zeroInboundConnectivity: Boolean(body.zeroInboundConnectivity),
            physicalKeySwitchLocked: Boolean(body.physicalKeySwitchLocked),
            usbPortsPhysicallyBlocked: Boolean(body.usbPortsPhysicallyBlocked),
            pmmdDualKioskEnforced: Boolean(body.pmmdDualKioskEnforced),
            firmwareSha256: String(body.firmwareSha256 || '').trim(),
            approvalStatus: 'PENDING_CSAT',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.cdaAssets.push(cda);
          appendAudit(st, {
            action: 'CDA_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.nuclearRegion,
            resourceType: 'cda',
            resourceId: cda.id,
            summary: `Registered CDA "${cda.name}" (${cda.dcsaLevel} / ${cda.ssepFunction})`,
          });
          return cda;
        });
        await notifyEvent('cda.registered', { cdaId: created.id, facilityId: created.facilityId }, created.nuclearRegion);
        return sendJson(res, 201, { cda: created, evaluation: evaluateCdaAsset(created) });
      }

      const cdaApproveMatch = pathname.match(/^\/api\/cdas\/([^/]+)\/approve$/);
      if (method === 'POST' && cdaApproveMatch) {
        const actor = requireAuth(req, 'cdas:approve');
        const cdaId = decodeURIComponent(cdaApproveMatch[1]);
        const body = await readJsonBody(req);
        const state = store.getState();
        const existing = (state.cdaAssets || []).find((a) => a.id === cdaId);
        if (!existing) {
          return sendJson(res, 404, { error: `CDA "${cdaId}" not found`, code: 'CDA_NOT_FOUND' });
        }
        requireRegionAccess(actor, existing.nuclearRegion);
        requireNotSelfApproval(actor, existing.createdBy);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'DCSA_CDA_ASSET_APPROVED',
        ]);

        // Atomic pre-mutation candidate validation
        const candidate = {
          ...existing,
          hardwareDataDiodeEnforced:
            body.hardwareDataDiodeEnforced !== undefined
              ? Boolean(body.hardwareDataDiodeEnforced)
              : existing.hardwareDataDiodeEnforced,
          zeroInboundConnectivity:
            body.zeroInboundConnectivity !== undefined
              ? Boolean(body.zeroInboundConnectivity)
              : existing.zeroInboundConnectivity,
          physicalKeySwitchLocked:
            body.physicalKeySwitchLocked !== undefined
              ? Boolean(body.physicalKeySwitchLocked)
              : existing.physicalKeySwitchLocked,
          usbPortsPhysicallyBlocked:
            body.usbPortsPhysicallyBlocked !== undefined
              ? Boolean(body.usbPortsPhysicallyBlocked)
              : existing.usbPortsPhysicallyBlocked,
          pmmdDualKioskEnforced:
            body.pmmdDualKioskEnforced !== undefined
              ? Boolean(body.pmmdDualKioskEnforced)
              : existing.pmmdDualKioskEnforced,
          firmwareSha256: body.firmwareSha256 !== undefined ? String(body.firmwareSha256).trim() : existing.firmwareSha256,
          approvalStatus: 'APPROVED',
        };
        const ev = evaluateCdaAsset(candidate);
        if (!ev.compliant) {
          return sendJson(res, 409, {
            error: `Cannot approve CDA "${cdaId}" — DCSA / Class 1E safety security gaps remain`,
            code: 'CDA_NON_COMPLIANT',
            blockers: ev.blockers,
          });
        }

        const approved = store.mutate((st) => {
          const target = st.cdaAssets.find((a) => a.id === cdaId);
          Object.assign(target, candidate);
          target.approvedBy = actor.id;
          target.approvedAt = new Date().toISOString();
          target.esig = esig;
          const cert = signCertificate(st, 'NSCD1', {
            cdaId: target.id,
            facilityId: target.facilityId,
            dcsaLevel: target.dcsaLevel,
            ssepFunction: target.ssepFunction,
            firmwareSha256: target.firmwareSha256,
            esig,
          });
          target.certificate = cert.token;
          target.kid = cert.kid;
          appendAudit(st, {
            action: 'CDA_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.nuclearRegion,
            resourceType: 'cda',
            resourceId: target.id,
            summary: `Dual-control approved CDA "${target.name}" with NSCD1 certificate`,
          });
          return target;
        });

        await notifyEvent('cda.approved', { cdaId: approved.id, facilityId: approved.facilityId }, approved.nuclearRegion);
        return sendJson(res, 200, { cda: approved, evaluation: evaluateCdaAsset(approved) });
      }

      // 7. CSP Inspection Audits
      if (method === 'GET' && pathname === '/api/audits') {
        const actor = requireAuth(req, 'audits:read');
        const facilityId = parsedUrl.searchParams.get('facilityId');
        const list = (store.getState().cspAudits || [])
          .filter((a) => canAccessNuclearRegion(actor, a.nuclearRegion) && (!facilityId || a.facilityId === facilityId))
          .map((a) => ({ ...a, evaluation: evaluateCspAudit(a) }));
        return sendJson(res, 200, { audits: list });
      }

      if (method === 'POST' && pathname === '/api/audits') {
        const actor = requireAuth(req, 'audits:write');
        const body = await readJsonBody(req);
        const state = store.getState();
        const fac = getFacilityOrThrow(state, body.facilityId);
        requireRegionAccess(actor, fac.nuclearRegion);
        const created = store.mutate((st) => {
          const aud = {
            id: randomId('aud'),
            facilityId: fac.id,
            nuclearRegion: fac.nuclearRegion,
            stage: String(body.stage || 'NRC_TRIENNIAL_CYBER_INSPECTION').toUpperCase(),
            title: String(body.title || 'Nuclear CSP Inspection Audit').trim(),
            level4DirectInboundPaths: Number(body.level4DirectInboundPaths ?? 0),
            pmmdDualKioskPassRatePct: Number(body.pmmdDualKioskPassRatePct ?? 100),
            cdaInventoryCoveragePct: Number(body.cdaInventoryCoveragePct ?? 100),
            logRetentionMonths: Number(body.logRetentionMonths ?? 36),
            unresolvedCriticalFindings: Number(body.unresolvedCriticalFindings ?? 0),
            minorObservationsCount: Number(body.minorObservationsCount ?? 0),
            manualScramFallbackVerified: Boolean(body.manualScramFallbackVerified),
            goldenBackupSha256: String(body.goldenBackupSha256 || '').trim(),
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.cspAudits.push(aud);
          appendAudit(st, {
            action: 'CSP_AUDIT_SUBMITTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.nuclearRegion,
            resourceType: 'audit',
            resourceId: aud.id,
            summary: `Submitted ${aud.stage} "${aud.title}"`,
          });
          return aud;
        });
        await notifyEvent('audit.submitted', { auditId: created.id, facilityId: created.facilityId }, created.nuclearRegion);
        return sendJson(res, 201, { audit: created, evaluation: evaluateCspAudit(created) });
      }

      const auditApproveMatch = pathname.match(/^\/api\/audits\/([^/]+)\/approve$/);
      if (method === 'POST' && auditApproveMatch) {
        const actor = requireAuth(req, 'audits:approve');
        const auditId = decodeURIComponent(auditApproveMatch[1]);
        const body = await readJsonBody(req);
        const state = store.getState();
        const existing = (state.cspAudits || []).find((a) => a.id === auditId);
        if (!existing) {
          return sendJson(res, 404, { error: `Audit "${auditId}" not found`, code: 'AUDIT_NOT_FOUND' });
        }
        requireRegionAccess(actor, existing.nuclearRegion);
        requireNotSelfApproval(actor, existing.createdBy);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'CSP_INSPECTION_AUDIT_APPROVED',
        ]);

        // Atomic candidate evaluation before mutation
        const candidate = {
          ...existing,
          level4DirectInboundPaths:
            body.level4DirectInboundPaths !== undefined
              ? Number(body.level4DirectInboundPaths)
              : existing.level4DirectInboundPaths,
          pmmdDualKioskPassRatePct:
            body.pmmdDualKioskPassRatePct !== undefined
              ? Number(body.pmmdDualKioskPassRatePct)
              : existing.pmmdDualKioskPassRatePct,
          cdaInventoryCoveragePct:
            body.cdaInventoryCoveragePct !== undefined
              ? Number(body.cdaInventoryCoveragePct)
              : existing.cdaInventoryCoveragePct,
          logRetentionMonths:
            body.logRetentionMonths !== undefined ? Number(body.logRetentionMonths) : existing.logRetentionMonths,
          unresolvedCriticalFindings:
            body.unresolvedCriticalFindings !== undefined
              ? Number(body.unresolvedCriticalFindings)
              : existing.unresolvedCriticalFindings,
          manualScramFallbackVerified:
            body.manualScramFallbackVerified !== undefined
              ? Boolean(body.manualScramFallbackVerified)
              : existing.manualScramFallbackVerified,
          goldenBackupSha256:
            body.goldenBackupSha256 !== undefined ? String(body.goldenBackupSha256).trim() : existing.goldenBackupSha256,
          status: 'APPROVED',
        };
        const ev = evaluateCspAudit(candidate);
        if (!ev.ready) {
          return sendJson(res, 409, {
            error: `Cannot approve CSP audit "${auditId}" — inspection blockers remain`,
            code: 'AUDIT_NOT_READY',
            blockers: ev.blockers,
          });
        }

        const approved = store.mutate((st) => {
          const target = st.cspAudits.find((a) => a.id === auditId);
          Object.assign(target, candidate);
          target.approvedBy = actor.id;
          target.approvedAt = new Date().toISOString();
          target.esig = esig;
          const cert = signCertificate(st, 'NSAU1', {
            auditId: target.id,
            facilityId: target.facilityId,
            stage: target.stage,
            level4DirectInboundPaths: target.level4DirectInboundPaths,
            pmmdDualKioskPassRatePct: target.pmmdDualKioskPassRatePct,
            esig,
          });
          target.certificate = cert.token;
          target.kid = cert.kid;
          appendAudit(st, {
            action: 'CSP_AUDIT_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.nuclearRegion,
            resourceType: 'audit',
            resourceId: target.id,
            summary: `Dual-control approved CSP audit "${target.title}" with NSAU1 certificate`,
          });
          return target;
        });

        await notifyEvent('audit.approved', { auditId: approved.id, facilityId: approved.facilityId }, approved.nuclearRegion);
        return sendJson(res, 200, { audit: approved, evaluation: evaluateCspAudit(approved) });
      }

      // 8. PMMD Dual-Kiosk Transfers & CSIA/CDA Change Windows
      if (method === 'GET' && pathname === '/api/pmmd-changes') {
        const actor = requireAuth(req, 'pmmd:read');
        const facilityId = parsedUrl.searchParams.get('facilityId');
        const list = (store.getState().pmmdChangeItems || [])
          .filter((m) => canAccessNuclearRegion(actor, m.nuclearRegion) && (!facilityId || m.facilityId === facilityId))
          .map((m) => ({ ...m, evaluation: evaluatePmmdOrChangeItem(m) }));
        return sendJson(res, 200, { items: list });
      }

      if (method === 'POST' && pathname === '/api/pmmd-changes') {
        const actor = requireAuth(req, 'pmmd:write');
        const body = await readJsonBody(req);
        const state = store.getState();
        const fac = getFacilityOrThrow(state, body.facilityId);
        requireRegionAccess(actor, fac.nuclearRegion);
        const kind = String(body.kind || 'PMMD_MEDIA_TRANSFER').toUpperCase();
        const created = store.mutate((st) => {
          const item =
            kind === 'CDA_CSIA_PATCH'
              ? {
                  id: randomId('csia'),
                  facilityId: fac.id,
                  nuclearRegion: fac.nuclearRegion,
                  kind: 'CDA_CSIA_PATCH',
                  title: String(body.title || 'CSIA / CDA Vulnerability Remediation').trim(),
                  cveId: String(body.cveId || '').trim(),
                  severity: String(body.severity || 'CRITICAL').toUpperCase(),
                  discoveredAt: body.discoveredAt || new Date().toISOString(),
                  compensatingControls: String(body.compensatingControls || '').trim(),
                  status: String(body.status || 'OPEN').toUpperCase(),
                  createdBy: actor.id,
                  createdAt: new Date().toISOString(),
                }
              : {
                  id: randomId('pmmd'),
                  facilityId: fac.id,
                  nuclearRegion: fac.nuclearRegion,
                  kind: 'PMMD_MEDIA_TRANSFER',
                  title: String(body.title || 'PMMD Level 3/4 Air-Gap Media Transfer').trim(),
                  vendorName: String(body.vendorName || 'Site I&C Maintenance').trim(),
                  dualAvKioskScanned: Boolean(body.dualAvKioskScanned),
                  cleanScanEnginesCount: Number(body.cleanScanEnginesCount ?? 0),
                  mediaSanitizedPostUse: Boolean(body.mediaSanitizedPostUse),
                  csatAuthorized: Boolean(body.csatAuthorized),
                  esigTicketApproved: Boolean(body.esigTicketApproved),
                  noWirelessBluetoothEnabled: Boolean(body.noWirelessBluetoothEnabled),
                  transferPayloadSha256: String(body.transferPayloadSha256 || '').trim(),
                  expiresAt: body.expiresAt || new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString(),
                  status: 'PENDING_APPROVAL',
                  createdBy: actor.id,
                  createdAt: new Date().toISOString(),
                };
          st.pmmdChangeItems.push(item);
          appendAudit(st, {
            action: 'PMMD_CSIA_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.nuclearRegion,
            resourceType: 'pmmd_change',
            resourceId: item.id,
            summary: `Created ${item.kind}: ${item.title}`,
          });
          return item;
        });
        await notifyEvent('pmmd.created', { itemId: created.id, kind: created.kind }, created.nuclearRegion);
        return sendJson(res, 201, { item: created, evaluation: evaluatePmmdOrChangeItem(created) });
      }

      const pmmdApproveMatch = pathname.match(/^\/api\/pmmd-changes\/([^/]+)\/approve$/);
      if (method === 'POST' && pmmdApproveMatch) {
        const actor = requireAuth(req, 'pmmd:approve');
        const itemId = decodeURIComponent(pmmdApproveMatch[1]);
        const body = await readJsonBody(req);
        const state = store.getState();
        const existing = (state.pmmdChangeItems || []).find((m) => m.id === itemId);
        if (!existing) {
          return sendJson(res, 404, { error: `PMMD/CSIA record "${itemId}" not found`, code: 'PMMD_NOT_FOUND' });
        }
        requireRegionAccess(actor, existing.nuclearRegion);
        requireNotSelfApproval(actor, existing.createdBy);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'PMMD_KIOSK_CSIA_APPROVED',
        ]);

        // Atomic candidate evaluation before mutation
        const candidate = { ...existing };
        if (existing.kind === 'CDA_CSIA_PATCH') {
          candidate.status = String(body.status || 'PATCHED').toUpperCase();
          if (body.compensatingControls !== undefined) {
            candidate.compensatingControls = String(body.compensatingControls).trim();
          }
        } else {
          if (body.dualAvKioskScanned !== undefined) candidate.dualAvKioskScanned = Boolean(body.dualAvKioskScanned);
          if (body.cleanScanEnginesCount !== undefined) candidate.cleanScanEnginesCount = Number(body.cleanScanEnginesCount);
          if (body.mediaSanitizedPostUse !== undefined) candidate.mediaSanitizedPostUse = Boolean(body.mediaSanitizedPostUse);
          if (body.csatAuthorized !== undefined) candidate.csatAuthorized = Boolean(body.csatAuthorized);
          if (body.esigTicketApproved !== undefined) candidate.esigTicketApproved = Boolean(body.esigTicketApproved);
          if (body.noWirelessBluetoothEnabled !== undefined) {
            candidate.noWirelessBluetoothEnabled = Boolean(body.noWirelessBluetoothEnabled);
          }
          if (body.transferPayloadSha256 !== undefined) {
            candidate.transferPayloadSha256 = String(body.transferPayloadSha256).trim();
          }
          candidate.status = 'APPROVED';
        }
        const ev = evaluatePmmdOrChangeItem(candidate);
        if (!ev.compliant) {
          return sendJson(res, 409, {
            error: `Cannot approve ${existing.kind} "${itemId}" — PMMD kiosk or CSIA criteria unmet`,
            code: 'PMMD_CSIA_NON_COMPLIANT',
            blockers: ev.blockers,
          });
        }

        const approved = store.mutate((st) => {
          const target = st.pmmdChangeItems.find((m) => m.id === itemId);
          Object.assign(target, candidate);
          target.approvedBy = actor.id;
          target.approvedAt = new Date().toISOString();
          target.esig = esig;
          const cert = signCertificate(st, 'NSPM1', {
            itemId: target.id,
            facilityId: target.facilityId,
            kind: target.kind,
            status: target.status,
            esig,
          });
          target.certificate = cert.token;
          target.kid = cert.kid;
          appendAudit(st, {
            action: 'PMMD_CSIA_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.nuclearRegion,
            resourceType: 'pmmd_change',
            resourceId: target.id,
            summary: `Dual-control approved ${target.kind} "${target.title}" with NSPM1 certificate`,
          });
          return target;
        });

        await notifyEvent('pmmd.approved', { itemId: approved.id, facilityId: approved.facilityId }, approved.nuclearRegion);
        return sendJson(res, 200, { item: approved, evaluation: evaluatePmmdOrChangeItem(approved) });
      }

      // 9. US NRC 10 CFR 73.77 Cyber Attack & Event Studio (1h / 4h / 8h Clocks)
      if (method === 'GET' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:read');
        const facilityId = parsedUrl.searchParams.get('facilityId');
        const list = (store.getState().incidents || [])
          .filter((i) => canAccessNuclearRegion(actor, i.nuclearRegion) && (!facilityId || i.facilityId === facilityId))
          .map((i) => ({ ...i, evaluation: evaluateNuclearIncident(i) }));
        return sendJson(res, 200, { incidents: list });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:write');
        const body = await readJsonBody(req);
        const state = store.getState();
        const fac = getFacilityOrThrow(state, body.facilityId);
        requireRegionAccess(actor, fac.nuclearRegion);
        const created = store.mutate((st) => {
          const inc = {
            id: randomId('inc'),
            facilityId: fac.id,
            nuclearRegion: fac.nuclearRegion,
            category: String(body.category || 'ACTIVE_CYBER_ATTACK_SSEP').toUpperCase(),
            notificationTier: String(body.notificationTier || 'TIER_1H_ACTIVE_ATTACK').toUpperCase(),
            severity: String(body.severity || 'CRITICAL').toUpperCase(),
            status: 'OPEN',
            detectedAt: body.detectedAt || new Date().toISOString(),
            nrcOpsCenterNotifiedAt: body.nrcOpsCenterNotifiedAt || null,
            ssepSafeShutdownVerified: Boolean(body.ssepSafeShutdownVerified),
            summary: String(body.summary || 'NRC 10 CFR 73.77 cyber event logged').trim(),
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.incidents.unshift(inc);
          appendAudit(st, {
            action: 'NRC_7377_INCIDENT_LOGGED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.nuclearRegion,
            resourceType: 'incident',
            resourceId: inc.id,
            summary: `Logged ${inc.notificationTier} nuclear cyber incident (${inc.category})`,
          });
          return inc;
        });
        await notifyEvent('incident.logged', { incidentId: created.id, facilityId: created.facilityId }, created.nuclearRegion);
        return sendJson(res, 201, { incident: created, evaluation: evaluateNuclearIncident(created) });
      }

      const incNotifyMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/notify-nrc$/);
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
          requireRegionAccess(actor, inc.nuclearRegion);
          inc.nrcOpsCenterNotifiedAt = body.nrcOpsCenterNotifiedAt || new Date().toISOString();
          inc.nrcEventNumber = String(body.nrcEventNumber || `EN-${Math.floor(50000 + Math.random() * 49000)}`);
          if (body.ssepSafeShutdownVerified !== undefined) {
            inc.ssepSafeShutdownVerified = Boolean(body.ssepSafeShutdownVerified);
          }
          if (inc.status === 'OPEN') inc.status = 'NRC_NOTIFIED';
          appendAudit(st, {
            action: 'NRC_7377_NOTIFIED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: inc.nuclearRegion,
            resourceType: 'incident',
            resourceId: inc.id,
            summary: `Logged US NRC Operations Center 10 CFR 73.77 notification (${inc.nrcEventNumber})`,
          });
          return inc;
        });
        await notifyEvent('incident.nrc_notified', { incidentId: updated.id, nrcEventNumber: updated.nrcEventNumber }, updated.nuclearRegion);
        return sendJson(res, 200, { incident: updated, evaluation: evaluateNuclearIncident(updated) });
      }

      const incCloseMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/);
      if (method === 'POST' && incCloseMatch) {
        const actor = requireAuth(req, 'incidents:close');
        const incId = decodeURIComponent(incCloseMatch[1]);
        const body = await readJsonBody(req);
        const state = store.getState();
        const existing = (state.incidents || []).find((i) => i.id === incId);
        if (!existing) {
          return sendJson(res, 404, { error: `Incident "${incId}" not found`, code: 'INCIDENT_NOT_FOUND' });
        }
        requireRegionAccess(actor, existing.nuclearRegion);
        requireNotSelfApproval(actor, existing.createdBy);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'NRC_7377_INCIDENT_CLOSED',
        ]);
        const closed = store.mutate((st) => {
          const target = st.incidents.find((i) => i.id === incId);
          target.status = 'CLOSED';
          target.ssepSafeShutdownVerified = true;
          if (!target.nrcOpsCenterNotifiedAt) target.nrcOpsCenterNotifiedAt = new Date().toISOString();
          target.closureNotes = String(body.closureNotes || 'Containment, SSEP verification & 60-day written report queued').trim();
          target.closedBy = actor.id;
          target.closedAt = new Date().toISOString();
          target.esig = esig;
          const cert = signCertificate(st, 'NSIN1', {
            incidentId: target.id,
            facilityId: target.facilityId,
            category: target.category,
            notificationTier: target.notificationTier,
            nrcOpsCenterNotifiedAt: target.nrcOpsCenterNotifiedAt,
            esig,
          });
          target.certificate = cert.token;
          target.kid = cert.kid;
          appendAudit(st, {
            action: 'NRC_7377_INCIDENT_CLOSED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.nuclearRegion,
            resourceType: 'incident',
            resourceId: target.id,
            summary: `Dual-control closed NRC 73.77 incident "${target.id}" with NSIN1 certificate`,
          });
          return target;
        });
        await notifyEvent('incident.closed', { incidentId: closed.id, facilityId: closed.facilityId }, closed.nuclearRegion);
        return sendJson(res, 200, { incident: closed, evaluation: evaluateNuclearIncident(closed) });
      }

      // 10. Class 1E Safety I&C & Digital Vendors (10 CFR Part 21)
      if (method === 'GET' && pathname === '/api/vendors') {
        const actor = requireAuth(req, 'vendors:read');
        const facilityId = parsedUrl.searchParams.get('facilityId');
        const list = (store.getState().class1eVendors || []).filter(
          (v) =>
            canAccessNuclearRegion(actor, v.nuclearRegion) &&
            (!facilityId || v.facilityId === facilityId || v.facilityId === 'FACILITY_ALL')
        );
        return sendJson(res, 200, { vendors: list });
      }

      if (method === 'POST' && pathname === '/api/vendors') {
        const actor = requireAuth(req, 'vendors:write');
        const body = await readJsonBody(req);
        const state = store.getState();
        const fac = getFacilityOrThrow(state, body.facilityId);
        requireRegionAccess(actor, fac.nuclearRegion);
        const created = store.mutate((st) => {
          const v = {
            id: randomId('vnd'),
            facilityId: fac.id,
            nuclearRegion: fac.nuclearRegion,
            vendorName: String(body.vendorName || 'Unnamed Digital I&C Vendor').trim(),
            productLine: String(body.productLine || 'Nuclear I&C Platform').trim(),
            suppliesClass1E: Boolean(body.suppliesClass1E),
            nrc10Cfr21Compliant: Boolean(body.nrc10Cfr21Compliant),
            cfatCyberTested: Boolean(body.cfatCyberTested),
            signedFirmwareSbom: Boolean(body.signedFirmwareSbom),
            foreignControlCleared: Boolean(body.foreignControlCleared),
            status: 'PENDING_CSAT',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.class1eVendors.push(v);
          appendAudit(st, {
            action: 'CLASS1E_VENDOR_SUBMITTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.nuclearRegion,
            resourceType: 'vendor',
            resourceId: v.id,
            summary: `Registered Class 1E/I&C vendor "${v.vendorName}" (PENDING_CSAT)`,
          });
          return v;
        });
        await notifyEvent('vendor.submitted', { vendorId: created.id, facilityId: created.facilityId }, created.nuclearRegion);
        return sendJson(res, 201, { vendor: created });
      }

      const vndApproveMatch = pathname.match(/^\/api\/vendors\/([^/]+)\/approve$/);
      if (method === 'POST' && vndApproveMatch) {
        const actor = requireAuth(req, 'vendors:approve');
        const vendorId = decodeURIComponent(vndApproveMatch[1]);
        const body = await readJsonBody(req);
        const state = store.getState();
        const existing = (state.class1eVendors || []).find((v) => v.id === vendorId);
        if (!existing) {
          return sendJson(res, 404, { error: `Vendor "${vendorId}" not found`, code: 'VENDOR_NOT_FOUND' });
        }
        requireRegionAccess(actor, existing.nuclearRegion);
        requireNotSelfApproval(actor, existing.createdBy);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'CLASS1E_VENDOR_SUPPLY_APPROVED',
        ]);
        const candidateNrc21 =
          body.nrc10Cfr21Compliant !== undefined ? Boolean(body.nrc10Cfr21Compliant) : existing.nrc10Cfr21Compliant;
        if (existing.suppliesClass1E && !candidateNrc21) {
          return sendJson(res, 409, {
            error: 'Cannot approve Class 1E safety vendor without 10 CFR Part 21 defect-reporting compliance',
            code: 'PART21_REQUIRED',
          });
        }

        const approved = store.mutate((st) => {
          const target = st.class1eVendors.find((v) => v.id === vendorId);
          target.nrc10Cfr21Compliant = candidateNrc21;
          if (body.cfatCyberTested !== undefined) target.cfatCyberTested = Boolean(body.cfatCyberTested);
          if (body.signedFirmwareSbom !== undefined) target.signedFirmwareSbom = Boolean(body.signedFirmwareSbom);
          if (body.foreignControlCleared !== undefined) target.foreignControlCleared = Boolean(body.foreignControlCleared);
          target.status = 'APPROVED';
          target.approvedBy = actor.id;
          target.approvedAt = new Date().toISOString();
          target.esig = esig;
          const cert = signCertificate(st, 'NSVN1', {
            vendorId: target.id,
            vendorName: target.vendorName,
            facilityId: target.facilityId,
            suppliesClass1E: target.suppliesClass1E,
            nrc10Cfr21Compliant: target.nrc10Cfr21Compliant,
            esig,
          });
          target.certificate = cert.token;
          target.kid = cert.kid;
          appendAudit(st, {
            action: 'CLASS1E_VENDOR_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.nuclearRegion,
            resourceType: 'vendor',
            resourceId: target.id,
            summary: `Dual-control approved Class 1E vendor "${target.vendorName}" with NSVN1 certificate`,
          });
          return target;
        });

        await notifyEvent('vendor.approved', { vendorId: approved.id, facilityId: approved.facilityId }, approved.nuclearRegion);
        return sendJson(res, 200, { vendor: approved });
      }

      // 11. Temporary Compensating-Measure Waivers (Non-Waivable Statutory Guard -> 403)
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:read');
        const list = (store.getState().waivers || []).filter((w) => canAccessNuclearRegion(actor, w.nuclearRegion));
        return sendJson(res, 200, { waivers: list });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:write');
        const body = await readJsonBody(req);
        const state = store.getState();
        const fac = getFacilityOrThrow(state, body.facilityId);
        requireRegionAccess(actor, fac.nuclearRegion);
        const waivedRef = String(body.waivedRef || '').trim().toUpperCase();
        if (!waivedRef) {
          return sendJson(res, 400, { error: 'waivedRef is required', code: 'INVALID_WAIVER' });
        }
        if (NON_WAIVABLE_CODES.has(waivedRef)) {
          return sendJson(res, 403, {
            error: `Statutory nuclear safety/reporting control "${waivedRef}" (10 CFR 73.77 / SSEP Manual Trip & SGI) CANNOT be waived`,
            code: 'NON_WAIVABLE_STATUTORY_CONTROL',
          });
        }
        const created = store.mutate((st) => {
          const w = {
            id: randomId('wav'),
            facilityId: fac.id,
            nuclearRegion: fac.nuclearRegion,
            waivedRef,
            justification: String(body.justification || 'Temporary compensating air-gap measure pending outage window').trim(),
            compensatingControls: String(body.compensatingControls || 'Continuous CSAT physical monitoring + unidirectional diode').trim(),
            expiresAt: body.expiresAt || new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString(),
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.waivers.push(w);
          appendAudit(st, {
            action: 'WAIVER_REQUESTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.nuclearRegion,
            resourceType: 'waiver',
            resourceId: w.id,
            summary: `Requested temporary compensating-measure waiver for ${w.waivedRef}`,
          });
          return w;
        });
        return sendJson(res, 201, { waiver: created });
      }

      const wavApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && wavApproveMatch) {
        const actor = requireAuth(req, 'waivers:approve');
        const waiverId = decodeURIComponent(wavApproveMatch[1]);
        const body = await readJsonBody(req);
        const state = store.getState();
        const existing = (state.waivers || []).find((w) => w.id === waiverId);
        if (!existing) {
          return sendJson(res, 404, { error: `Waiver "${waiverId}" not found`, code: 'WAIVER_NOT_FOUND' });
        }
        requireRegionAccess(actor, existing.nuclearRegion);
        requireNotSelfApproval(actor, existing.createdBy);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'NUCLEAR_COMPENSATING_WAIVER_APPROVED',
        ]);
        const approved = store.mutate((st) => {
          const target = st.waivers.find((w) => w.id === waiverId);
          target.status = 'APPROVED';
          target.approvedBy = actor.id;
          target.approvedAt = new Date().toISOString();
          target.esig = esig;
          const cert = signCertificate(st, 'NSWA1', {
            waiverId: target.id,
            facilityId: target.facilityId,
            waivedRef: target.waivedRef,
            expiresAt: target.expiresAt,
            esig,
          });
          target.certificate = cert.token;
          target.kid = cert.kid;
          appendAudit(st, {
            action: 'WAIVER_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.nuclearRegion,
            resourceType: 'waiver',
            resourceId: target.id,
            summary: `Dual-control approved waiver "${target.id}" (${target.waivedRef}) with NSWA1 certificate`,
          });
          return target;
        });
        return sendJson(res, 200, { waiver: approved });
      }

      // 12. Governance Reactor / Refueling Outage Cyber Change Freezes
      if (method === 'GET' && pathname === '/api/freezes') {
        requireAuth(req, 'overview:read');
        return sendJson(res, 200, { freezes: store.getState().freezes || [] });
      }

      if (method === 'POST' && pathname === '/api/freezes') {
        const actor = requireAuth(req, 'governance:freeze');
        const body = await readJsonBody(req);
        const facilityId = String(body.facilityId || 'ALL');
        const created = store.mutate((st) => {
          const frz = {
            id: randomId('frz'),
            facilityId,
            reason: String(body.reason || 'Reactor Power-Ascension / Refueling Outage Cyber Change Freeze').trim(),
            active: true,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.freezes.unshift(frz);
          appendAudit(st, {
            action: 'FACILITY_FREEZE_ACTIVATED',
            actorId: actor.id,
            actorRole: actor.role,
            resourceType: 'freeze',
            resourceId: frz.id,
            summary: `Activated nuclear cyber freeze for ${frz.facilityId}: ${frz.reason}`,
          });
          return frz;
        });
        await notifyEvent('freeze.activated', { freezeId: created.id, facilityId: created.facilityId });
        return sendJson(res, 201, { freeze: created });
      }

      const frzReleaseMatch = pathname.match(/^\/api\/freezes\/([^/]+)\/release$/);
      if (method === 'POST' && frzReleaseMatch) {
        const actor = requireAuth(req, 'governance:freeze');
        const freezeId = decodeURIComponent(frzReleaseMatch[1]);
        const released = store.mutate((st) => {
          const frz = (st.freezes || []).find((f) => f.id === freezeId);
          if (!frz) {
            const err = new Error(`Freeze "${freezeId}" not found`);
            err.status = 404;
            err.code = 'FREEZE_NOT_FOUND';
            throw err;
          }
          frz.active = false;
          frz.releasedBy = actor.id;
          frz.releasedAt = new Date().toISOString();
          appendAudit(st, {
            action: 'FACILITY_FREEZE_RELEASED',
            actorId: actor.id,
            actorRole: actor.role,
            resourceType: 'freeze',
            resourceId: frz.id,
            summary: `Released nuclear cyber freeze "${frz.id}" for ${frz.facilityId}`,
          });
          return frz;
        });
        await notifyEvent('freeze.released', { freezeId: released.id, facilityId: released.facilityId });
        return sendJson(res, 200, { freeze: released });
      }

      // 13. Nuclear Fleet Posture Radar (24h cooldown -> 429 unless force: true)
      if (method === 'GET' && pathname === '/api/radar/runs') {
        requireAuth(req, 'overview:read');
        return sendJson(res, 200, { runs: store.getState().radarRuns || [] });
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, 'radar:run');
        const body = await readJsonBody(req);
        const state = store.getState();
        const latest = (state.radarRuns || [])[0];
        const cooldownMs = 24 * 3600 * 1000;
        if (latest && !body.force && Date.now() - new Date(latest.runAt).getTime() < cooldownMs) {
          return sendJson(res, 429, {
            error: 'Fleet Posture Radar ran within the last 24 hours; pass force: true to override cooldown',
            code: 'RADAR_COOLDOWN_ACTIVE',
            lastRunAt: latest.runAt,
          });
        }
        const report = store.mutate((st) => {
          const rep = runFleetRadar(st, actor);
          appendAudit(st, {
            action: 'FLEET_POSTURE_RADAR_RUN',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: rep.regionScope,
            resourceType: 'radar',
            resourceId: rep.kid,
            summary: `Executed signed Nuclear Fleet Posture Radar (NSPR1): ${rep.alertsCount} alert(s), exposure ${rep.totalExposureFormatted}`,
          });
          return rep;
        });
        await notifyEvent('radar.completed', { alertsCount: report.alertsCount, kid: report.kid });
        return sendJson(res, 200, report);
      }

      // 14. 20-Year AES-256-GCM AAD Safeguards Information (SGI) Evidence Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:read');
        const vault = store.getState().vault || { activeKekId: null, records: [] };
        const records = (vault.records || [])
          .filter((r) => canAccessNuclearRegion(actor, r.nuclearRegion))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, { activeKekId: vault.activeKekId, records });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:write');
        const body = await readJsonBody(req);
        const state = store.getState();
        let region = String(body.nuclearRegion || 'US_NRC_REGION_I').toUpperCase();
        if (body.facilityId && body.facilityId !== 'global') {
          const fac = getFacilityOrThrow(state, body.facilityId);
          region = fac.nuclearRegion;
        }
        requireRegionAccess(actor, region);
        const rec = store.mutate((st) => {
          const saved = storeVaultDocument(st, { ...body, nuclearRegion: region }, actor);
          appendAudit(st, {
            action: 'SGI_VAULT_STORED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: region,
            resourceType: 'vault',
            resourceId: saved.id,
            summary: `Encrypted SGI evidence "${saved.title}" in 20-year AES-256-GCM vault`,
          });
          return saved;
        });
        return sendJson(res, 201, { record: rec });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, 'vault:rotate');
        const rot = store.mutate((st) => {
          const out = rotateVaultKek(st, actor);
          appendAudit(st, {
            action: 'SGI_VAULT_KEK_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            resourceType: 'vault',
            resourceId: out.newKekId,
            summary: `Rotated SGI Vault KEK from ${out.oldKekId} to ${out.newKekId} (${out.rewrapped} DEKs rewrapped)`,
          });
          return out;
        });
        return sendJson(res, 200, rot);
      }

      const vaultDecMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'GET' && vaultDecMatch) {
        const actor = requireAuth(req, 'vault:decrypt');
        const recId = decodeURIComponent(vaultDecMatch[1]);
        const state = store.getState();
        const found = ((state.vault && state.vault.records) || []).find((r) => r.id === recId);
        if (found) requireRegionAccess(actor, found.nuclearRegion);
        const decrypted = decryptVaultDocument(state, recId);
        return sendJson(res, 200, decrypted);
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, 'vault:hold');
        const recId = decodeURIComponent(vaultHoldMatch[1]);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => {
          const resMeta = setVaultLegalHold(st, recId, body.legalHold !== false, body.reason);
          appendAudit(st, {
            action: 'SGI_VAULT_LEGAL_HOLD_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: resMeta.nuclearRegion,
            resourceType: 'vault',
            resourceId: recId,
            summary: `Set SGI vault legal hold=${resMeta.legalHold} on ${recId}`,
          });
          return resMeta;
        });
        return sendJson(res, 200, { record: updated });
      }

      const vaultDelMatch = pathname.match(/^\/api\/vault\/([^/]+)$/);
      if (method === 'DELETE' && vaultDelMatch) {
        const actor = requireAuth(req, 'vault:shred');
        const recId = decodeURIComponent(vaultDelMatch[1]);
        const overrideRetention = parsedUrl.searchParams.get('overrideRetention') === 'true';
        const shredded = store.mutate((st) => {
          const out = shredVaultDocument(st, recId, { overrideRetention });
          appendAudit(st, {
            action: 'SGI_VAULT_SHREDDED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: out.nuclearRegion,
            resourceType: 'vault',
            resourceId: recId,
            summary: `Cryptographically shredded SGI vault record ${recId}`,
          });
          return out;
        });
        return sendJson(res, 200, { record: shredded });
      }

      // 15. Zero-Leakage NRC Resident Inspector & Class 1E Vendor Portal
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requireAuth(req, 'portal:admin');
        const invites = (store.getState().portalInvites || []).map((i) => ({
          id: i.id,
          inviteCode: i.inviteCode,
          portalRole: i.portalRole,
          organization: i.organization,
          facilityId: i.facilityId,
          nuclearRegion: i.nuclearRegion,
          status: i.status,
          expiresAt: i.expiresAt,
          createdAt: i.createdAt,
        }));
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        const state = store.getState();
        const fac = getFacilityOrThrow(state, body.facilityId);
        requireRegionAccess(actor, fac.nuclearRegion);
        const pin = String(body.pin || '').trim();
        if (pin.length < 4) {
          return sendJson(res, 400, { error: 'Portal invite PIN must be at least 4 characters', code: 'INVALID_PIN' });
        }
        const created = store.mutate((st) => {
          const inv = {
            id: randomId('inv'),
            inviteCode: String(body.inviteCode || `NRC-${cryptoRandomSuffix()}`).trim().toUpperCase(),
            pinHash: hashSecretPin(pin),
            portalRole: String(body.portalRole || 'NRC_RESIDENT_INSPECTOR').toUpperCase(),
            organization: String(body.organization || 'External NRC Inspector / Class 1E Vendor').trim(),
            facilityId: fac.id,
            nuclearRegion: fac.nuclearRegion,
            status: 'ACTIVE',
            expiresAt: body.expiresAt || new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString(),
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.portalInvites.unshift(inv);
          appendAudit(st, {
            action: 'PORTAL_INVITE_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.nuclearRegion,
            resourceType: 'portal_invite',
            resourceId: inv.id,
            summary: `Created scoped external portal invite ${inv.inviteCode} (${inv.portalRole}) for ${fac.id}`,
          });
          return inv;
        });
        return sendJson(res, 201, {
          invite: {
            id: created.id,
            inviteCode: created.inviteCode,
            portalRole: created.portalRole,
            organization: created.organization,
            facilityId: created.facilityId,
            status: created.status,
            expiresAt: created.expiresAt,
          },
        });
      }

      const invRevokeMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && invRevokeMatch) {
        const actor = requireAuth(req, 'portal:admin');
        const inviteId = decodeURIComponent(invRevokeMatch[1]);
        const revoked = store.mutate((st) => {
          const inv = (st.portalInvites || []).find((i) => i.id === inviteId);
          if (!inv) {
            const err = new Error(`Portal invite "${inviteId}" not found`);
            err.status = 404;
            err.code = 'INVITE_NOT_FOUND';
            throw err;
          }
          inv.status = 'REVOKED';
          inv.revokedBy = actor.id;
          inv.revokedAt = new Date().toISOString();
          appendAudit(st, {
            action: 'PORTAL_INVITE_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: inv.nuclearRegion,
            resourceType: 'portal_invite',
            resourceId: inv.id,
            summary: `Revoked external portal invite ${inv.inviteCode}`,
          });
          return inv;
        });
        return sendJson(res, 200, { id: revoked.id, status: revoked.status });
      }

      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const code = String(body.inviteCode || '').trim().toUpperCase();
        const pin = String(body.pin || '');
        const state = store.getState();
        const invite = (state.portalInvites || []).find(
          (i) => String(i.inviteCode).toUpperCase() === code && i.status === 'ACTIVE'
        );
        if (!invite || !verifySecretPin(pin, invite.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid invite code or PIN', code: 'PORTAL_LOGIN_FAILED' });
        }
        if (invite.expiresAt && new Date(invite.expiresAt).getTime() < Date.now()) {
          return sendJson(res, 401, { error: 'Portal invite expired', code: 'INVITE_EXPIRED' });
        }
        const signed = signPortalToken(state, {
          inviteId: invite.id,
          inviteCode: invite.inviteCode,
          portalRole: invite.portalRole,
          organization: invite.organization,
          facilityId: invite.facilityId,
        });
        return sendJson(res, 200, {
          token: signed.token,
          portalRole: invite.portalRole,
          organization: invite.organization,
          facilityId: invite.facilityId,
          expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
        });
      }

      if (method === 'POST' && pathname === '/api/portal/logout') {
        const ver = requirePortalAuth(req);
        store.mutate((st) => {
          if (!Array.isArray(st.revokedJtis)) st.revokedJtis = [];
          if (ver.payload.jti) st.revokedJtis.push(ver.payload.jti);
        });
        return sendJson(res, 200, { ok: true, revokedJti: ver.payload.jti });
      }

      if (method === 'GET' && pathname === '/api/portal/dossier') {
        const ver = requirePortalAuth(req);
        const bundle = buildNuclearDossierBundle(store.getState(), ver.payload.facilityId);
        // Zero-leakage: strip internal credentials/other facilities completely
        return sendJson(res, 200, {
          portalRole: ver.payload.portalRole,
          organization: ver.payload.organization,
          scopedFacilityId: ver.payload.facilityId,
          dossier: bundle,
        });
      }

      if (method === 'POST' && pathname === '/api/portal/vendor-submission') {
        const ver = requirePortalAuth(req);
        const body = await readJsonBody(req);
        const state = store.getState();
        const fac = getFacilityOrThrow(state, ver.payload.facilityId);
        const created = store.mutate((st) => {
          const v = {
            id: randomId('vnd'),
            facilityId: fac.id,
            nuclearRegion: fac.nuclearRegion,
            vendorName: String(body.vendorName || ver.payload.organization).trim(),
            productLine: String(body.productLine || 'Class 1E Safety I&C Component').trim(),
            suppliesClass1E: body.suppliesClass1E !== false,
            nrc10Cfr21Compliant: Boolean(body.nrc10Cfr21Compliant),
            cfatCyberTested: Boolean(body.cfatCyberTested),
            signedFirmwareSbom: Boolean(body.signedFirmwareSbom),
            foreignControlCleared: Boolean(body.foreignControlCleared),
            status: 'PENDING_CSAT',
            submittedViaPortalInvite: ver.payload.inviteId,
            createdBy: `portal:${ver.payload.inviteId}`,
            createdAt: new Date().toISOString(),
          };
          st.class1eVendors.push(v);
          appendAudit(st, {
            action: 'PORTAL_CLASS1E_VENDOR_SUBMITTED',
            actorId: `portal:${ver.payload.inviteId}`,
            actorRole: ver.payload.portalRole,
            regionScope: fac.nuclearRegion,
            resourceType: 'vendor',
            resourceId: v.id,
            summary: `External portal Class 1E vendor submission "${v.vendorName}" (blocks gate until CSAT approval)`,
          });
          return v;
        });
        await notifyEvent('portal.vendor_submitted', { vendorId: created.id, facilityId: created.facilityId }, created.nuclearRegion);
        return sendJson(res, 201, { vendor: created });
      }

      // 16. Webhooks & Live SSE Stream
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, 'webhooks:read');
        const list = (store.getState().webhooks || []).map((w) => ({
          id: w.id,
          name: w.name,
          url: w.url,
          events: w.events,
          active: w.active,
          createdAt: w.createdAt,
          rotatedAt: w.rotatedAt || null,
          secretPreview: `${String(w.secret).slice(0, 10)}...`,
        }));
        return sendJson(res, 200, { webhooks: list });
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
            resourceType: 'webhook',
            resourceId: h.id,
            summary: `Created webhook "${h.name}" -> ${h.url}`,
          });
          return h;
        });
        return sendJson(res, 201, { webhook: hook });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, 'webhooks:write');
        const whId = decodeURIComponent(whRotateMatch[1]);
        const updated = store.mutate((st) => {
          const h = rotateWebhookSecret(st, whId);
          appendAudit(st, {
            action: 'WEBHOOK_SECRET_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            resourceType: 'webhook',
            resourceId: h.id,
            summary: `Rotated dual-secret HMAC signing key for webhook "${h.id}"`,
          });
          return h;
        });
        return sendJson(res, 200, { webhook: updated });
      }

      if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
        requireAuth(req, 'webhooks:read');
        return sendJson(res, 200, { deliveries: store.getState().webhookDeliveries || [] });
      }

      const delReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && delReplayMatch) {
        requireAuth(req, 'webhooks:write');
        const delId = decodeURIComponent(delReplayMatch[1]);
        const replayed = await replayDelivery(store.getState(), delId, {
          allowLoopback: allowLoopbackWebhooks,
        });
        store.save();
        return sendJson(res, 200, { delivery: replayed });
      }

      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, 'overview:read', parsedUrl);
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, actor);
        return;
      }

      // 17. Formula-Safe UTF-8 BOM CSV Exports & SHA-256 Audit Chain
      if (method === 'GET' && pathname === '/api/exports/cdas.csv') {
        const actor = requireAuth(req, 'exports:read');
        const csv = exportCdaAssetsCsv(store.getState(), actor.regionScope);
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="nucsecforge-cdas.csv"',
        });
        return res.end(Buffer.from(csv, 'utf8'));
      }

      if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
        const actor = requireAuth(req, 'exports:read');
        const csv = exportIncidentsCsv(store.getState(), actor.regionScope);
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="nucsecforge-nrc7377-incidents.csv"',
        });
        return res.end(Buffer.from(csv, 'utf8'));
      }

      if (method === 'GET' && pathname === '/api/audit-log') {
        const actor = requireAuth(req, 'audit:read');
        const all = store.getState().auditLog || [];
        const entries = all.filter((e) => canAccessNuclearRegion(actor, e.regionScope));
        return sendJson(res, 200, {
          chainVerification: verifyAuditChain(all),
          entries: entries.slice(-200).reverse(),
        });
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal server error',
        code: err.code || 'INTERNAL_ERROR',
      });
    }
  }

  function cryptoRandomSuffix() {
    return randomId('p').slice(2, 8).toUpperCase();
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res);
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
  const port = Number(process.env.PORT || 3117);
  const host = process.env.HOST || '127.0.0.1';
  const srv = createNucSecForgeServer({
    dataFile: process.env.NUCSECFORGE_DATA_FILE,
    allowLoopbackWebhooks: process.env.NUCSECFORGE_ALLOW_LOOPBACK_WEBHOOKS === 'true',
  });
  srv.listen(port, host, () => {
    console.log(`NucSecForge Command Studio listening at http://${host}:${port}`);
  });
}

module.exports = { createNucSecForgeServer };
