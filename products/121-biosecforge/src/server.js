'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { AtomicStore } = require('./store');
const { createSeedState } = require('./seed');
const { SseHub } = require('./sse-hub');
const {
  assertNoPrototypePollution,
  randomId,
  hashSecretPin,
  verifySecretPin,
  ensureSigningKeys,
  rotateSigningKey,
  getJwksDocument,
  signCertificate,
  signPortalToken,
  verifyPortalToken,
  verifyActorEsigReauth,
  appendAudit,
  verifyAuditChain,
  authenticateActor,
  hasPermission,
  canAccessBioRegion,
} = require('./security');
const {
  validateFsapEntityId,
  validateCliaIsoLabId,
  validateNcbiTaxId,
  classifyFacilityScope,
  buildBaselineControls,
  evaluateLabOtAsset,
  evaluateBioriskAudit,
  evaluateDnaOrderOrPatch,
  evaluateBioIncident,
} = require('./biosec-engine');
const {
  NON_WAIVABLE_CODES,
  evaluateFacilityGate,
  buildBioOverview,
  runBioRadar,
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
  buildBioDossierBundle,
  exportBioDossierHtml,
  exportLabOtAssetsCsv,
  exportIncidentsCsv,
} = require('./exporters');

const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');
const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function setSecurityHeaders(res, isWidget = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  if (!isWidget) {
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
    );
  } else {
    res.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'self'");
  }
}

function sendJson(res, status, data) {
  setSecurityHeaders(res, false);
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function sendText(res, status, contentType, text, isWidget = false) {
  setSecurityHeaders(res, isWidget);
  const buf = Buffer.from(text, 'utf8');
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
  });
  res.end(buf);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > 2 * 1024 * 1024) {
        const err = new Error('Request payload exceeds 2MB limit');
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
      let parsed;
      try {
        parsed = JSON.parse(raw);
      } catch {
        const err = new Error('Malformed JSON request body');
        err.status = 400;
        err.code = 'INVALID_JSON';
        return reject(err);
      }
      try {
        assertNoPrototypePollution(parsed);
      } catch (pollErr) {
        return reject(pollErr);
      }
      return resolve(parsed);
    });
    req.on('error', reject);
  });
}

function createBioSecForgeServer(options = {}) {
  const dataFile = options.dataFile || path.resolve(__dirname, '..', 'data', 'biosecforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const store = new AtomicStore(dataFile, createSeedState);
  const sseHub = new SseHub();

  function requireAuth(req, permission) {
    const apiKey = req.headers['x-api-key'] || '';
    const actor = authenticateActor(store.getState(), apiKey);
    if (!actor) {
      const err = new Error('Missing or invalid X-API-Key');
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

  function requireRegionAccess(actor, bioRegion) {
    if (!canAccessBioRegion(actor, bioRegion)) {
      const err = new Error(`Actor region scope "${actor.regionScope}" cannot access biosecurity region "${bioRegion}"`);
      err.status = 403;
      err.code = 'REGION_FORBIDDEN';
      throw err;
    }
  }

  function findFacilityOr404(state, facilityId) {
    const fac = (state.facilities || []).find((f) => f.id === facilityId);
    if (!fac) {
      const err = new Error(`Biosecurity facility "${facilityId}" not found`);
      err.status = 404;
      err.code = 'FACILITY_NOT_FOUND';
      throw err;
    }
    return fac;
  }

  function requirePortalAuth(req) {
    const auth = String(req.headers.authorization || '');
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : String(req.headers['x-portal-token'] || '').trim();
    const verified = verifyPortalToken(store.getState(), token);
    if (!verified.valid) {
      const err = new Error(`Invalid or revoked portal session: ${verified.reason}`);
      err.status = 401;
      err.code = 'PORTAL_UNAUTHORIZED';
      throw err;
    }
    return verified;
  }

  function notifyAsync(eventName, payload, regionScope = 'ALL') {
    sseHub.broadcast(eventName, payload, regionScope);
    return emitWebhookEvent(store.getState(), eventName, payload, {
      allowLoopback: allowLoopbackWebhooks,
    }).then(() => {
      store.save();
    });
  }

  function serveStatic(req, res, pathname) {
    const rawPathPart = String(req.url || '').split('?')[0];
    if (rawPathPart.includes('..') || rawPathPart.includes('%2e') || rawPathPart.includes('%2E') || rawPathPart.includes('\\')) {
      return sendJson(res, 403, { error: 'Path traversal blocked', code: 'PATH_TRAVERSAL_BLOCKED' });
    }

    let relPath = pathname;
    if (relPath === '/') relPath = '/index.html';
    else if (relPath === '/portal') relPath = '/portal.html';

    let decoded;
    try {
      decoded = decodeURIComponent(relPath);
    } catch {
      return sendJson(res, 400, { error: 'Invalid path encoding', code: 'BAD_PATH' });
    }
    if (decoded.includes('..') || decoded.includes('\0') || decoded.includes('\\')) {
      return sendJson(res, 403, { error: 'Path traversal blocked', code: 'PATH_TRAVERSAL_BLOCKED' });
    }
    const target = path.resolve(PUBLIC_DIR, `.${decoded}`);
    if (!target.startsWith(PUBLIC_DIR + path.sep) && target !== PUBLIC_DIR) {
      return sendJson(res, 403, { error: 'Path traversal blocked', code: 'PATH_TRAVERSAL_BLOCKED' });
    }
    if (!fs.existsSync(target) || !fs.statSync(target).isFile()) {
      return sendJson(res, 404, { error: 'Static asset not found', code: 'NOT_FOUND' });
    }
    const ext = path.extname(target).toLowerCase();
    const mime = MIME_TYPES[ext] || 'application/octet-stream';
    const content = fs.readFileSync(target, 'utf8');
    return sendText(res, 200, mime, content, relPath === '/widget.js');
  }

  const server = http.createServer(async (req, res) => {
    const rawPathPart = String(req.url || '').split('?')[0];
    if (rawPathPart.includes('..') || rawPathPart.includes('%2e%2e') || rawPathPart.includes('%2E%2E')) {
      return sendJson(res, 403, { error: 'Path traversal blocked', code: 'PATH_TRAVERSAL_BLOCKED' });
    }

    const urlObj = new URL(req.url, 'http://127.0.0.1');
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // 1. Health & Public Discovery Endpoints
      if (method === 'GET' && pathname === '/health') {
        const st = store.getState();
        ensureSigningKeys(st);
        return sendJson(res, 200, {
          ok: true,
          product: 'BioSecForge',
          version: '1.0.0',
          standards: st.meta.standards,
          facilitiesCount: (st.facilities || []).length,
          activeSigningKid: st.signingKeys[0].kid,
          ts: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwksDocument(store.getState()));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const overview = buildBioOverview(store.getState(), { regionScope: 'ALL' });
        return sendJson(res, 200, {
          product: 'BioSecForge',
          totalFacilities: overview.totalFacilities,
          facilitiesPassed: overview.facilitiesPassed,
          facilitiesBlocked: overview.facilitiesBlocked,
          facilitiesFrozen: overview.facilitiesFrozen,
          totalContainmentSuites: overview.totalContainmentSuites,
          openIncidents: overview.openIncidents,
          status: overview.facilitiesBlocked === 0 && overview.facilitiesFrozen === 0 ? 'CLEARED' : 'ATTENTION_REQUIRED',
          generatedAt: overview.generatedAt,
        });
      }

      // 2. Offline-Capable Public Authoritative Biosecurity Validators
      if (method === 'POST' && pathname === '/api/validate/fsap-id') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateFsapEntityId(body.fsapEntityId || body.fsapId || ''));
      }

      if (method === 'POST' && pathname === '/api/validate/clia-iso') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateCliaIsoLabId(body.cliaIsoLabId || body.labId || ''));
      }

      if (method === 'POST' && pathname === '/api/validate/ncbi-taxid') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateNcbiTaxId(body.taxId || body.ncbiTaxId || ''));
      }

      // 3. Static Studio, Portal & Shadow-DOM Widget
      if (method === 'GET' && !pathname.startsWith('/api/')) {
        return serveStatic(req, res, pathname);
      }

      // 4. External Zero-Leakage CDC/USDA FSAP Inspector & DNA/Bioreactor OEM Portal API
      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const code = String(body.code || '').trim().toUpperCase();
        const pin = String(body.pin || '').trim();
        const st = store.getState();
        const invite = (st.portalInvites || []).find(
          (i) => String(i.code).toUpperCase() === code && i.status === 'ACTIVE'
        );
        if (!invite || !verifySecretPin(pin, invite.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid portal invite code or PIN', code: 'PORTAL_LOGIN_FAILED' });
        }
        if (invite.expiresAt && new Date(invite.expiresAt).getTime() < Date.now()) {
          return sendJson(res, 401, { error: 'Portal invite has expired', code: 'INVITE_EXPIRED' });
        }
        const signed = signPortalToken(st, {
          inviteId: invite.id,
          facilityId: invite.facilityId,
          bioRegion: invite.bioRegion,
          partnerType: invite.partnerType,
          partnerName: invite.partnerName,
        });
        appendAudit(st, {
          action: 'PORTAL_LOGIN',
          actorId: invite.id,
          actorRole: invite.partnerType,
          regionScope: invite.bioRegion,
          resourceType: 'facility',
          resourceId: invite.facilityId,
          summary: `External portal login by ${invite.partnerName}`,
        });
        store.save();
        return sendJson(res, 200, {
          token: signed.token,
          partnerName: invite.partnerName,
          partnerType: invite.partnerType,
          facilityId: invite.facilityId,
          expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
        });
      }

      if (method === 'POST' && pathname === '/api/portal/logout') {
        const session = requirePortalAuth(req);
        store.mutate((st) => {
          if (!Array.isArray(st.revokedJtis)) st.revokedJtis = [];
          st.revokedJtis.push(session.payload.jti);
          appendAudit(st, {
            action: 'PORTAL_LOGOUT',
            actorId: session.payload.inviteId,
            actorRole: session.payload.partnerType,
            regionScope: session.payload.bioRegion,
            resourceType: 'facility',
            resourceId: session.payload.facilityId,
            summary: 'External portal session revoked via logout',
          });
        });
        return sendJson(res, 200, { ok: true, revoked: true });
      }

      if (method === 'GET' && pathname === '/api/portal/dossier') {
        const session = requirePortalAuth(req);
        const st = store.getState();
        const bundle = buildBioDossierBundle(st, session.payload.facilityId);
        // Zero-Leakage Scoped Dossier: single facility only, no other facilities or vault plaintext
        return sendJson(res, 200, {
          partnerName: session.payload.partnerName,
          partnerType: session.payload.partnerType,
          schema: bundle.schema,
          facility: bundle.facility,
          gate: bundle.gate,
          controls: bundle.controls,
          labOtAssets: bundle.labOtAssets,
          bioriskAudits: bundle.bioriskAudits,
          bioVendors: bundle.bioVendors,
          vaultEvidence: bundle.vaultEvidence,
          jwks: bundle.jwks,
        });
      }

      if (method === 'POST' && pathname === '/api/portal/vendor-submission') {
        const session = requirePortalAuth(req);
        const body = await readJsonBody(req);
        const vendorName = String(body.vendorName || '').trim();
        if (!vendorName) {
          return sendJson(res, 400, { error: 'vendorName is required', code: 'VALIDATION_ERROR' });
        }
        const record = store.mutate((st) => {
          const rec = {
            id: randomId('vnd'),
            facilityId: session.payload.facilityId,
            bioRegion: session.payload.bioRegion,
            vendorName,
            suppliesDnaSynthesizers: Boolean(body.suppliesDnaSynthesizers ?? true),
            hhsScreeningCompliant: Boolean(body.hhsScreeningCompliant ?? true),
            signedFirmwareSbom: Boolean(body.signedFirmwareSbom ?? true),
            noCloudTelemetryCertified: Boolean(body.noCloudTelemetryCertified ?? true),
            status: 'PENDING_REVIEW',
            certificate: null,
            submittedViaPortal: true,
            createdBy: session.payload.inviteId,
            approvedBy: null,
            createdAt: new Date().toISOString(),
            approvedAt: null,
          };
          st.bioVendors.unshift(rec);
          appendAudit(st, {
            action: 'PORTAL_VENDOR_SUBMITTED',
            actorId: session.payload.inviteId,
            actorRole: session.payload.partnerType,
            regionScope: session.payload.bioRegion,
            resourceType: 'vendor',
            resourceId: rec.id,
            summary: `External portal submitted bio-supplier "${vendorName}" (gate paused pending RO approval)`,
          });
          return rec;
        });
        await notifyAsync('vendor.portal_submitted', { vendorId: record.id, facilityId: record.facilityId }, record.bioRegion);
        return sendJson(res, 201, { vendor: record });
      }

      // 5. Authenticated Internal APIs
      if (method === 'GET' && pathname === '/api/auth/whoami') {
        const actor = requireAuth(req);
        return sendJson(res, 200, {
          id: actor.id,
          name: actor.name,
          role: actor.role,
          regionScope: actor.regionScope,
          hasEsigPin: Boolean(actor.esigPinHash),
        });
      }

      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, 'overview:read');
        setSecurityHeaders(res, false);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, actor);
        return undefined;
      }

      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, 'overview:read');
        return sendJson(res, 200, buildBioOverview(store.getState(), actor));
      }

      // Facilities
      if (method === 'GET' && pathname === '/api/facilities') {
        const actor = requireAuth(req, 'facilities:read');
        const st = store.getState();
        const list = (st.facilities || [])
          .filter((f) => canAccessBioRegion(actor, f.bioRegion))
          .map((f) => ({
            ...f,
            gate: evaluateFacilityGate(st, f.id),
          }));
        return sendJson(res, 200, { facilities: list });
      }

      if (method === 'POST' && pathname === '/api/facilities') {
        const actor = requireAuth(req, 'facilities:write');
        const body = await readJsonBody(req);
        const name = String(body.name || '').trim();
        if (!name) return sendJson(res, 400, { error: 'Facility name is required', code: 'VALIDATION_ERROR' });

        const fsap = validateFsapEntityId(body.fsapEntityId);
        if (!fsap.valid) return sendJson(res, 400, { error: fsap.reason, code: 'INVALID_FSAP_ENTITY_ID' });
        const lab = validateCliaIsoLabId(body.cliaIsoLabId);
        if (!lab.valid) return sendJson(res, 400, { error: lab.reason, code: 'INVALID_CLIA_ISO_LAB_ID' });
        const tax = validateNcbiTaxId(body.primaryPathogenTaxId || 'txid2697049');
        if (!tax.valid) return sendJson(res, 400, { error: tax.reason, code: 'INVALID_NCBI_TAXID' });

        const scope = classifyFacilityScope(body);
        requireRegionAccess(actor, scope.bioRegion);

        const facilityId = String(body.id || randomId('fac')).trim();
        const stNow = store.getState();
        if ((stNow.facilities || []).some((f) => f.id === facilityId)) {
          return sendJson(res, 409, { error: `Facility "${facilityId}" already exists`, code: 'DUPLICATE_FACILITY' });
        }

        const result = store.mutate((st) => {
          const fac = {
            id: facilityId,
            name,
            fsapEntityId: fsap.normalized,
            cliaIsoLabId: lab.normalized,
            primaryPathogenTaxId: tax.normalized,
            primaryPathogenName: tax.organism,
            responsibleOfficialName: String(body.responsibleOfficialName || actor.name).trim(),
            dailyBatchShutdownUsd: Math.max(25000, Number(body.dailyBatchShutdownUsd || 240000)),
            ...scope,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.facilities.push(fac);
          const ctrls = buildBaselineControls(fac.id, fac.bioRegion);
          st.controls.push(...ctrls);
          appendAudit(st, {
            action: 'FACILITY_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.bioRegion,
            resourceType: 'facility',
            resourceId: fac.id,
            summary: `Registered biosecurity facility "${fac.name}" (${fac.fsapEntityId} / ${fac.cliaIsoLabId}) with 12 FSAP/ISO 35001 controls`,
          });
          return { facility: fac, controlsCreated: ctrls.length };
        });

        await notifyAsync('facility.created', { facilityId: result.facility.id, fsapEntityId: result.facility.fsapEntityId }, result.facility.bioRegion);
        return sendJson(res, 201, result);
      }

      const gateMatch = pathname.match(/^\/api\/facilities\/([^/]+)\/gate$/);
      if (method === 'GET' && gateMatch) {
        const actor = requireAuth(req, 'facilities:read');
        const st = store.getState();
        const fac = findFacilityOr404(st, decodeURIComponent(gateMatch[1]));
        requireRegionAccess(actor, fac.bioRegion);
        return sendJson(res, 200, evaluateFacilityGate(st, fac.id));
      }

      const certifyMatch = pathname.match(/^\/api\/facilities\/([^/]+)\/certify$/);
      if (method === 'POST' && certifyMatch) {
        const actor = requireAuth(req, 'facilities:certify');
        const body = await readJsonBody(req);
        const st = store.getState();
        const fac = findFacilityOr404(st, decodeURIComponent(certifyMatch[1]));
        requireRegionAccess(actor, fac.bioRegion);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'FSAP_FACILITY_BIORISK_CERTIFIED', [
          'FSAP_FACILITY_BIORISK_CERTIFIED',
        ]);
        const gate = evaluateFacilityGate(st, fac.id);
        if (gate.decision !== 'PASS') {
          return sendJson(res, 409, {
            error: `Cannot certify biosecurity facility "${fac.id}": gate decision is ${gate.decision}`,
            code: 'FACILITY_GATE_BLOCKED',
            gate,
          });
        }

        const cert = store.mutate((s) => {
          const payload = {
            type: 'BIOSEC_FACILITY_FSAP_CERTIFIED',
            facilityId: fac.id,
            fsapEntityId: fac.fsapEntityId,
            cliaIsoLabId: fac.cliaIsoLabId,
            primaryPathogenTaxId: fac.primaryPathogenTaxId,
            decision: gate.decision,
            controlsVerified: gate.controlsVerified,
            esig,
          };
          const signed = signCertificate(s, 'BSFC1', payload);
          const target = s.facilities.find((f) => f.id === fac.id);
          target.lastCertifiedAt = esig.signedAt;
          target.certificate = signed.token;
          appendAudit(s, {
            action: 'FACILITY_CERTIFIED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.bioRegion,
            resourceType: 'facility',
            resourceId: fac.id,
            summary: `Sealed Ed25519 BSFC1 FSAP/ISO 35001 readiness certificate for ${fac.name}`,
          });
          return signed;
        });

        await notifyAsync('facility.certified', { facilityId: fac.id, kid: cert.kid }, fac.bioRegion);
        return sendJson(res, 200, { certificate: cert.token, kid: cert.kid, payload: cert.payload });
      }

      const dossierMatch = pathname.match(/^\/api\/facilities\/([^/]+)\/dossier$/);
      if (method === 'GET' && dossierMatch) {
        const actor = requireAuth(req, 'exports:read');
        const st = store.getState();
        const fac = findFacilityOr404(st, decodeURIComponent(dossierMatch[1]));
        requireRegionAccess(actor, fac.bioRegion);
        return sendJson(res, 200, buildBioDossierBundle(st, fac.id));
      }

      const dossierHtmlMatch = pathname.match(/^\/api\/facilities\/([^/]+)\/dossier\.html$/);
      if (method === 'GET' && dossierHtmlMatch) {
        const actor = requireAuth(req, 'exports:read');
        const st = store.getState();
        const fac = findFacilityOr404(st, decodeURIComponent(dossierHtmlMatch[1]));
        requireRegionAccess(actor, fac.bioRegion);
        return sendText(res, 200, 'text/html; charset=utf-8', exportBioDossierHtml(st, fac.id));
      }

      // Controls
      if (method === 'GET' && pathname === '/api/controls') {
        const actor = requireAuth(req, 'controls:read');
        const fid = urlObj.searchParams.get('facilityId');
        const list = (store.getState().controls || []).filter(
          (c) => canAccessBioRegion(actor, c.bioRegion) && (!fid || c.facilityId === fid)
        );
        return sendJson(res, 200, { controls: list });
      }

      const ctrlPatchMatch = pathname.match(/^\/api\/controls\/([^/]+)$/);
      if (method === 'PATCH' && ctrlPatchMatch) {
        const actor = requireAuth(req, 'controls:write');
        const body = await readJsonBody(req);
        const ctrlId = decodeURIComponent(ctrlPatchMatch[1]);
        const st = store.getState();
        const existing = (st.controls || []).find((c) => c.id === ctrlId);
        if (!existing) return sendJson(res, 404, { error: 'Control not found', code: 'CONTROL_NOT_FOUND' });
        requireRegionAccess(actor, existing.bioRegion);
        const allowedStatuses = new Set(['VERIFIED', 'IN_PROGRESS', 'FAILED']);
        const nextStatus = String(body.status || existing.status).toUpperCase();
        if (!allowedStatuses.has(nextStatus)) {
          return sendJson(res, 400, { error: `Invalid control status "${nextStatus}"`, code: 'VALIDATION_ERROR' });
        }
        const updated = store.mutate((s) => {
          const c = s.controls.find((x) => x.id === ctrlId);
          c.status = nextStatus;
          if (body.evidenceRef !== undefined) c.evidenceRef = String(body.evidenceRef);
          c.updatedAt = new Date().toISOString();
          appendAudit(s, {
            action: 'CONTROL_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: c.bioRegion,
            resourceType: 'control',
            resourceId: c.id,
            summary: `Updated control ${c.code} to ${c.status}`,
          });
          return c;
        });
        await notifyAsync('control.updated', { controlId: updated.id, status: updated.status }, updated.bioRegion);
        return sendJson(res, 200, { control: updated });
      }

      // Lab OT Assets (Bioreactors, HVAC/HEPA BMS, DNA Synthesizers, Dual-Custody Freezer PACS)
      if (method === 'GET' && pathname === '/api/lab-ot-assets') {
        const actor = requireAuth(req, 'lab_ot:read');
        const fid = urlObj.searchParams.get('facilityId');
        const list = (store.getState().labOtAssets || [])
          .filter((a) => canAccessBioRegion(actor, a.bioRegion) && (!fid || a.facilityId === fid))
          .map((a) => ({ ...a, evaluation: evaluateLabOtAsset(a) }));
        return sendJson(res, 200, { labOtAssets: list });
      }

      if (method === 'POST' && pathname === '/api/lab-ot-assets') {
        const actor = requireAuth(req, 'lab_ot:write');
        const body = await readJsonBody(req);
        const st = store.getState();
        const fac = findFacilityOr404(st, body.facilityId);
        requireRegionAccess(actor, fac.bioRegion);
        const name = String(body.name || '').trim();
        if (!name) return sendJson(res, 400, { error: 'Lab OT asset name is required', code: 'VALIDATION_ERROR' });

        const rec = store.mutate((s) => {
          const item = {
            id: randomId('lot'),
            facilityId: fac.id,
            bioRegion: fac.bioRegion,
            name,
            assetClass: String(body.assetClass || 'BSL_BIOREACTOR_SCADA_PLC').toUpperCase(),
            vendorName: String(body.vendorName || 'Unknown Bio-OEM').trim(),
            tier1AgentAsset: Boolean(body.tier1AgentAsset),
            dualCustodyBiometricEnforced: Boolean(body.dualCustodyBiometricEnforced),
            otAirGapSegmented: Boolean(body.otAirGapSegmented),
            outboundTelemetryBlocked: Boolean(body.outboundTelemetryBlocked),
            mfaEnforced: Boolean(body.mfaEnforced),
            plcRunSwitchLocked: Boolean(body.plcRunSwitchLocked),
            usbPortsLocked: Boolean(body.usbPortsLocked),
            firmwareSha256: String(body.firmwareSha256 || '').trim(),
            approvalStatus: 'PENDING',
            certificate: null,
            createdBy: actor.id,
            approvedBy: null,
            createdAt: new Date().toISOString(),
            approvedAt: null,
          };
          s.labOtAssets.unshift(item);
          appendAudit(s, {
            action: 'LAB_OT_ASSET_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.bioRegion,
            resourceType: 'lab_ot_asset',
            resourceId: item.id,
            summary: `Registered lab OT asset "${item.name}" (${item.assetClass})`,
          });
          return item;
        });
        return sendJson(res, 201, { labOtAsset: rec, evaluation: evaluateLabOtAsset(rec) });
      }

      const lotApproveMatch = pathname.match(/^\/api\/lab-ot-assets\/([^/]+)\/approve$/);
      if (method === 'POST' && lotApproveMatch) {
        const actor = requireAuth(req, 'lab_ot:approve');
        const body = await readJsonBody(req);
        const assetId = decodeURIComponent(lotApproveMatch[1]);
        const st = store.getState();
        const existing = (st.labOtAssets || []).find((a) => a.id === assetId);
        if (!existing) return sendJson(res, 404, { error: 'Lab OT asset not found', code: 'LAB_OT_ASSET_NOT_FOUND' });
        requireRegionAccess(actor, existing.bioRegion);

        if (existing.createdBy === actor.id) {
          return sendJson(res, 409, {
            error: 'Dual-control Separation of Duties violation: creator cannot self-approve lab OT asset',
            code: 'SOD_VIOLATION',
          });
        }
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'BSL_LAB_OT_AIRGAP_APPROVED', [
          'BSL_LAB_OT_AIRGAP_APPROVED',
        ]);

        // Atomic candidate validation BEFORE mutating state
        const candidate = {
          ...existing,
          dualCustodyBiometricEnforced:
            body.dualCustodyBiometricEnforced !== undefined
              ? Boolean(body.dualCustodyBiometricEnforced)
              : existing.dualCustodyBiometricEnforced,
          otAirGapSegmented:
            body.otAirGapSegmented !== undefined ? Boolean(body.otAirGapSegmented) : existing.otAirGapSegmented,
          outboundTelemetryBlocked:
            body.outboundTelemetryBlocked !== undefined
              ? Boolean(body.outboundTelemetryBlocked)
              : existing.outboundTelemetryBlocked,
          mfaEnforced: body.mfaEnforced !== undefined ? Boolean(body.mfaEnforced) : existing.mfaEnforced,
          plcRunSwitchLocked:
            body.plcRunSwitchLocked !== undefined ? Boolean(body.plcRunSwitchLocked) : existing.plcRunSwitchLocked,
          usbPortsLocked: body.usbPortsLocked !== undefined ? Boolean(body.usbPortsLocked) : existing.usbPortsLocked,
          firmwareSha256: body.firmwareSha256 !== undefined ? String(body.firmwareSha256).trim() : existing.firmwareSha256,
          approvalStatus: 'APPROVED',
        };
        const ev = evaluateLabOtAsset(candidate);
        if (!ev.compliant) {
          return sendJson(res, 409, {
            error: 'Cannot approve non-compliant BSL lab OT asset under 42 CFR Part 73 / ISO 35001',
            code: 'LAB_OT_NON_COMPLIANT',
            blockers: ev.blockers,
          });
        }

        const out = store.mutate((s) => {
          const target = s.labOtAssets.find((a) => a.id === assetId);
          Object.assign(target, candidate);
          target.approvedBy = actor.id;
          target.approvedAt = esig.signedAt;
          const signed = signCertificate(s, 'BSOT1', {
            type: 'BIOSEC_LAB_OT_APPROVED',
            assetId: target.id,
            facilityId: target.facilityId,
            assetClass: target.assetClass,
            firmwareSha256: target.firmwareSha256,
            esig,
          });
          target.certificate = signed.token;
          appendAudit(s, {
            action: 'LAB_OT_ASSET_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.bioRegion,
            resourceType: 'lab_ot_asset',
            resourceId: target.id,
            summary: `Approved lab OT asset "${target.name}" and sealed Ed25519 BSOT1 certificate`,
          });
          return { labOtAsset: target, certificate: signed.token, kid: signed.kid };
        });
        await notifyAsync('lab_ot.approved', { assetId: out.labOtAsset.id, facilityId: out.labOtAsset.facilityId }, out.labOtAsset.bioRegion);
        return sendJson(res, 200, out);
      }

      // FSAP Inspections, Vial Inventories & Containment Recertification Audits
      if (method === 'GET' && pathname === '/api/audits') {
        const actor = requireAuth(req, 'audits:read');
        const fid = urlObj.searchParams.get('facilityId');
        const list = (store.getState().bioriskAudits || [])
          .filter((r) => canAccessBioRegion(actor, r.bioRegion) && (!fid || r.facilityId === fid))
          .map((r) => ({ ...r, evaluation: evaluateBioriskAudit(r) }));
        return sendJson(res, 200, { audits: list });
      }

      if (method === 'POST' && pathname === '/api/audits') {
        const actor = requireAuth(req, 'audits:write');
        const body = await readJsonBody(req);
        const st = store.getState();
        const fac = findFacilityOr404(st, body.facilityId);
        requireRegionAccess(actor, fac.bioRegion);

        const rec = store.mutate((s) => {
          const item = {
            id: randomId('aud'),
            facilityId: fac.id,
            bioRegion: fac.bioRegion,
            stage: String(body.stage || 'CDC_USDA_FSAP_TRIENNIAL_INSPECTION').toUpperCase(),
            title: String(body.title || 'CDC/USDA FSAP Inspection & Vial Inventory Audit').trim(),
            unreconciledVialDiscrepancies: Number(body.unreconciledVialDiscrepancies ?? 0),
            unscreenedSraPersonnel: Number(body.unscreenedSraPersonnel ?? 0),
            negativePressureHepaVerified: Boolean(body.negativePressureHepaVerified),
            mfaCoveragePct: Number(body.mfaCoveragePct ?? 0),
            criticalFindingsOpen: Number(body.criticalFindingsOpen ?? 0),
            manualContainmentFailSafeVerified: Boolean(body.manualContainmentFailSafeVerified),
            offlineGoldenBackupSha256: String(body.offlineGoldenBackupSha256 || '').trim(),
            approvalStatus: 'PENDING',
            certificate: null,
            createdBy: actor.id,
            approvedBy: null,
            createdAt: new Date().toISOString(),
            approvedAt: null,
          };
          s.bioriskAudits.unshift(item);
          appendAudit(s, {
            action: 'BIORISK_AUDIT_SUBMITTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.bioRegion,
            resourceType: 'audit',
            resourceId: item.id,
            summary: `Submitted ${item.stage} "${item.title}"`,
          });
          return item;
        });
        return sendJson(res, 201, { audit: rec, evaluation: evaluateBioriskAudit(rec) });
      }

      const audApproveMatch = pathname.match(/^\/api\/audits\/([^/]+)\/approve$/);
      if (method === 'POST' && audApproveMatch) {
        const actor = requireAuth(req, 'audits:approve');
        const body = await readJsonBody(req);
        const auditId = decodeURIComponent(audApproveMatch[1]);
        const st = store.getState();
        const existing = (st.bioriskAudits || []).find((a) => a.id === auditId);
        if (!existing) return sendJson(res, 404, { error: 'Biorisk audit not found', code: 'AUDIT_NOT_FOUND' });
        requireRegionAccess(actor, existing.bioRegion);

        if (existing.createdBy === actor.id) {
          return sendJson(res, 409, { error: 'Dual-control SoD violation: creator cannot self-approve audit', code: 'SOD_VIOLATION' });
        }
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'FSAP_INSPECTION_INVENTORY_APPROVED', [
          'FSAP_INSPECTION_INVENTORY_APPROVED',
        ]);

        const candidate = {
          ...existing,
          unreconciledVialDiscrepancies:
            body.unreconciledVialDiscrepancies !== undefined
              ? Number(body.unreconciledVialDiscrepancies)
              : existing.unreconciledVialDiscrepancies,
          unscreenedSraPersonnel:
            body.unscreenedSraPersonnel !== undefined
              ? Number(body.unscreenedSraPersonnel)
              : existing.unscreenedSraPersonnel,
          negativePressureHepaVerified:
            body.negativePressureHepaVerified !== undefined
              ? Boolean(body.negativePressureHepaVerified)
              : existing.negativePressureHepaVerified,
          mfaCoveragePct: body.mfaCoveragePct !== undefined ? Number(body.mfaCoveragePct) : existing.mfaCoveragePct,
          criticalFindingsOpen:
            body.criticalFindingsOpen !== undefined ? Number(body.criticalFindingsOpen) : existing.criticalFindingsOpen,
          manualContainmentFailSafeVerified:
            body.manualContainmentFailSafeVerified !== undefined
              ? Boolean(body.manualContainmentFailSafeVerified)
              : existing.manualContainmentFailSafeVerified,
          offlineGoldenBackupSha256:
            body.offlineGoldenBackupSha256 !== undefined
              ? String(body.offlineGoldenBackupSha256).trim()
              : existing.offlineGoldenBackupSha256,
          approvalStatus: 'APPROVED',
        };
        const ev = evaluateBioriskAudit(candidate);
        if (!ev.ready) {
          return sendJson(res, 409, {
            error: 'Cannot approve biorisk audit with open vial discrepancy, SRA vetting, or containment blockers',
            code: 'BIORISK_AUDIT_BLOCKED',
            blockers: ev.blockers,
          });
        }

        const out = store.mutate((s) => {
          const target = s.bioriskAudits.find((a) => a.id === auditId);
          Object.assign(target, candidate);
          target.approvedBy = actor.id;
          target.approvedAt = esig.signedAt;
          const signed = signCertificate(s, 'BSAU1', {
            type: 'BIOSEC_AUDIT_APPROVED',
            auditId: target.id,
            facilityId: target.facilityId,
            stage: target.stage,
            esig,
          });
          target.certificate = signed.token;
          appendAudit(s, {
            action: 'BIORISK_AUDIT_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.bioRegion,
            resourceType: 'audit',
            resourceId: target.id,
            summary: `Approved ${target.stage} and sealed Ed25519 BSAU1 certificate`,
          });
          return { audit: target, certificate: signed.token, kid: signed.kid };
        });
        await notifyAsync('audit.approved', { auditId: out.audit.id, facilityId: out.audit.facilityId }, out.audit.bioRegion);
        return sendJson(res, 200, out);
      }

      // HHS DNA Synthesis Screening Orders & Lab OT CISA KEV Patches
      if (method === 'GET' && pathname === '/api/dna-patches') {
        const actor = requireAuth(req, 'dna_patches:read');
        const fid = urlObj.searchParams.get('facilityId');
        const list = (store.getState().dnaPatchItems || [])
          .filter((m) => canAccessBioRegion(actor, m.bioRegion) && (!fid || m.facilityId === fid))
          .map((m) => ({ ...m, evaluation: evaluateDnaOrderOrPatch(m) }));
        return sendJson(res, 200, { dnaPatches: list });
      }

      if (method === 'POST' && pathname === '/api/dna-patches') {
        const actor = requireAuth(req, 'dna_patches:write');
        const body = await readJsonBody(req);
        const st = store.getState();
        const fac = findFacilityOr404(st, body.facilityId);
        requireRegionAccess(actor, fac.bioRegion);

        const rec = store.mutate((s) => {
          const item = {
            id: randomId('dp'),
            facilityId: fac.id,
            bioRegion: fac.bioRegion,
            kind: String(body.kind || 'DNA_SYNTHESIS_ORDER_SCREEN').toUpperCase(),
            title: String(body.title || 'HHS DNA Synthesis Screening / Lab OT Patch').trim(),
            customerKycVerified: Boolean(body.customerKycVerified),
            sanctionsCleared: Boolean(body.sanctionsCleared),
            sequenceLengthNt: Number(body.sequenceLengthNt ?? 0),
            screeningEnginesClean: Number(body.screeningEnginesClean ?? 0),
            sequenceOfConcernFlagged: Boolean(body.sequenceOfConcernFlagged),
            legitimateUseEndUserVerified: Boolean(body.legitimateUseEndUserVerified),
            fbiWmdEscalationCleared: Boolean(body.fbiWmdEscalationCleared),
            sequenceManifestSha256: String(body.sequenceManifestSha256 || '').trim(),
            cveId: String(body.cveId || '').trim(),
            targetAssetName: String(body.targetAssetName || '').trim(),
            cisaKev: Boolean(body.cisaKev),
            patchStatus: String(body.patchStatus || 'OPEN').toUpperCase(),
            detectedAt: body.detectedAt || new Date().toISOString(),
            compensatingControls: String(body.compensatingControls || '').trim(),
            approvalStatus: 'PENDING',
            certificate: null,
            createdBy: actor.id,
            approvedBy: null,
            createdAt: new Date().toISOString(),
            approvedAt: null,
          };
          s.dnaPatchItems.unshift(item);
          appendAudit(s, {
            action: 'DNA_PATCH_SUBMITTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.bioRegion,
            resourceType: 'dna_patch',
            resourceId: item.id,
            summary: `Logged ${item.kind} "${item.title}"`,
          });
          return item;
        });
        return sendJson(res, 201, { dnaPatch: rec, evaluation: evaluateDnaOrderOrPatch(rec) });
      }

      const dpApproveMatch = pathname.match(/^\/api\/dna-patches\/([^/]+)\/approve$/);
      if (method === 'POST' && dpApproveMatch) {
        const actor = requireAuth(req, 'dna_patches:approve');
        const body = await readJsonBody(req);
        const itemId = decodeURIComponent(dpApproveMatch[1]);
        const st = store.getState();
        const existing = (st.dnaPatchItems || []).find((m) => m.id === itemId);
        if (!existing) return sendJson(res, 404, { error: 'DNA screening or patch item not found', code: 'ITEM_NOT_FOUND' });
        requireRegionAccess(actor, existing.bioRegion);

        if (existing.createdBy === actor.id) {
          return sendJson(res, 409, { error: 'Dual-control SoD violation: creator cannot self-approve', code: 'SOD_VIOLATION' });
        }
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'HHS_DNA_SCREEN_OT_PATCH_APPROVED', [
          'HHS_DNA_SCREEN_OT_PATCH_APPROVED',
        ]);

        const candidate = {
          ...existing,
          customerKycVerified:
            body.customerKycVerified !== undefined ? Boolean(body.customerKycVerified) : existing.customerKycVerified,
          sanctionsCleared:
            body.sanctionsCleared !== undefined ? Boolean(body.sanctionsCleared) : existing.sanctionsCleared,
          sequenceLengthNt:
            body.sequenceLengthNt !== undefined ? Number(body.sequenceLengthNt) : existing.sequenceLengthNt,
          screeningEnginesClean:
            body.screeningEnginesClean !== undefined ? Number(body.screeningEnginesClean) : existing.screeningEnginesClean,
          sequenceOfConcernFlagged:
            body.sequenceOfConcernFlagged !== undefined
              ? Boolean(body.sequenceOfConcernFlagged)
              : existing.sequenceOfConcernFlagged,
          legitimateUseEndUserVerified:
            body.legitimateUseEndUserVerified !== undefined
              ? Boolean(body.legitimateUseEndUserVerified)
              : existing.legitimateUseEndUserVerified,
          fbiWmdEscalationCleared:
            body.fbiWmdEscalationCleared !== undefined
              ? Boolean(body.fbiWmdEscalationCleared)
              : existing.fbiWmdEscalationCleared,
          sequenceManifestSha256:
            body.sequenceManifestSha256 !== undefined
              ? String(body.sequenceManifestSha256).trim()
              : existing.sequenceManifestSha256,
          patchStatus: body.patchStatus !== undefined ? String(body.patchStatus).toUpperCase() : existing.patchStatus,
          compensatingControls:
            body.compensatingControls !== undefined
              ? String(body.compensatingControls).trim()
              : existing.compensatingControls,
          approvalStatus: 'APPROVED',
        };
        const ev = evaluateDnaOrderOrPatch(candidate);
        if (!ev.compliant) {
          return sendJson(res, 409, {
            error: 'Cannot approve non-compliant HHS DNA synthesis order or Lab OT KEV patch',
            code: 'DNA_PATCH_NON_COMPLIANT',
            blockers: ev.blockers,
          });
        }

        const out = store.mutate((s) => {
          const target = s.dnaPatchItems.find((m) => m.id === itemId);
          Object.assign(target, candidate);
          target.approvedBy = actor.id;
          target.approvedAt = esig.signedAt;
          const signed = signCertificate(s, 'BSDN1', {
            type: 'BIOSEC_DNA_PATCH_APPROVED',
            itemId: target.id,
            facilityId: target.facilityId,
            kind: target.kind,
            esig,
          });
          target.certificate = signed.token;
          appendAudit(s, {
            action: 'DNA_PATCH_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.bioRegion,
            resourceType: 'dna_patch',
            resourceId: target.id,
            summary: `Approved ${target.kind} "${target.title}" and sealed Ed25519 BSDN1 certificate`,
          });
          return { dnaPatch: target, certificate: signed.token, kid: signed.kid };
        });
        await notifyAsync('dna_patch.approved', { itemId: out.dnaPatch.id }, out.dnaPatch.bioRegion);
        return sendJson(res, 200, out);
      }

      // Incidents (Immediate FSAP Form 3 1h / FBI WMD 24h / EU NIS2 Health 24h)
      if (method === 'GET' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:read');
        const fid = urlObj.searchParams.get('facilityId');
        const list = (store.getState().incidents || [])
          .filter((i) => canAccessBioRegion(actor, i.bioRegion) && (!fid || i.facilityId === fid))
          .map((i) => ({ ...i, evaluation: evaluateBioIncident(i) }));
        return sendJson(res, 200, { incidents: list });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:write');
        const body = await readJsonBody(req);
        const st = store.getState();
        const fac = findFacilityOr404(st, body.facilityId);
        requireRegionAccess(actor, fac.bioRegion);

        const rec = store.mutate((s) => {
          const item = {
            id: randomId('inc'),
            facilityId: fac.id,
            bioRegion: fac.bioRegion,
            category: String(body.category || 'SELECT_AGENT_THEFT_LOSS_RELEASE').toUpperCase(),
            notificationTier: String(body.notificationTier || 'IMMEDIATE_FSAP_FORM3_THEFT_LOSS_RELEASE').toUpperCase(),
            severity: String(body.severity || 'CRITICAL').toUpperCase(),
            status: 'OPEN',
            summary: String(body.summary || 'BSL containment or select-agent biosecurity incident').trim(),
            detectedAt: body.detectedAt || new Date().toISOString(),
            regulatorNotifiedAt: body.regulatorNotifiedAt || null,
            fsapForm3Number: body.fsapForm3Number || null,
            containmentLockdownVerified: Boolean(body.containmentLockdownVerified),
            createdBy: actor.id,
            closedBy: null,
            closedAt: null,
            certificate: null,
          };
          s.incidents.unshift(item);
          appendAudit(s, {
            action: 'INCIDENT_REPORTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.bioRegion,
            resourceType: 'incident',
            resourceId: item.id,
            summary: `Opened ${item.notificationTier} incident (${item.severity}): ${item.summary}`,
          });
          return item;
        });
        await notifyAsync('incident.opened', { incidentId: rec.id, facilityId: rec.facilityId }, rec.bioRegion);
        return sendJson(res, 201, { incident: rec, evaluation: evaluateBioIncident(rec) });
      }

      const incNotifyMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/file-form3$/);
      if (method === 'POST' && incNotifyMatch) {
        const actor = requireAuth(req, 'incidents:write');
        const body = await readJsonBody(req);
        const incId = decodeURIComponent(incNotifyMatch[1]);
        const st = store.getState();
        const existing = (st.incidents || []).find((i) => i.id === incId);
        if (!existing) return sendJson(res, 404, { error: 'Incident not found', code: 'INCIDENT_NOT_FOUND' });
        requireRegionAccess(actor, existing.bioRegion);

        const updated = store.mutate((s) => {
          const target = s.incidents.find((i) => i.id === incId);
          target.regulatorNotifiedAt = body.regulatorNotifiedAt || new Date().toISOString();
          target.fsapForm3Number = String(body.fsapForm3Number || `FSAP-F3-${Date.now().toString().slice(-6)}`);
          if (body.containmentLockdownVerified !== undefined) {
            target.containmentLockdownVerified = Boolean(body.containmentLockdownVerified);
          }
          target.status = 'FORM3_FILED';
          appendAudit(s, {
            action: 'INCIDENT_FORM3_FILED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.bioRegion,
            resourceType: 'incident',
            resourceId: target.id,
            summary: `Filed CDC/USDA FSAP Form 3 / FBI WMD notice ${target.fsapForm3Number}`,
          });
          return target;
        });
        return sendJson(res, 200, { incident: updated, evaluation: evaluateBioIncident(updated) });
      }

      const incCloseMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/);
      if (method === 'POST' && incCloseMatch) {
        const actor = requireAuth(req, 'incidents:close');
        const body = await readJsonBody(req);
        const incId = decodeURIComponent(incCloseMatch[1]);
        const st = store.getState();
        const existing = (st.incidents || []).find((i) => i.id === incId);
        if (!existing) return sendJson(res, 404, { error: 'Incident not found', code: 'INCIDENT_NOT_FOUND' });
        requireRegionAccess(actor, existing.bioRegion);

        if (existing.createdBy === actor.id) {
          return sendJson(res, 409, { error: 'Dual-control SoD violation: creator cannot self-close incident', code: 'SOD_VIOLATION' });
        }
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'FSAP_FORM3_INCIDENT_CLOSED', [
          'FSAP_FORM3_INCIDENT_CLOSED',
        ]);
        const lockdownOk =
          body.containmentLockdownVerified !== undefined
            ? Boolean(body.containmentLockdownVerified)
            : existing.containmentLockdownVerified;
        if (!existing.regulatorNotifiedAt) {
          return sendJson(res, 409, {
            error: 'Cannot close biosecurity incident before filing CDC/USDA FSAP Form 3 / FBI WMD notification',
            code: 'FSAP_FORM3_REQUIRED',
          });
        }
        if (!lockdownOk) {
          return sendJson(res, 409, {
            error: 'Cannot close incident without verifying BSL-3/4 containment lock-down & effluent sterilization continuity',
            code: 'CONTAINMENT_LOCKDOWN_REQUIRED',
          });
        }

        const out = store.mutate((s) => {
          const target = s.incidents.find((i) => i.id === incId);
          target.containmentLockdownVerified = true;
          target.status = 'CLOSED';
          target.closedBy = actor.id;
          target.closedAt = esig.signedAt;
          target.rootCauseSummary = String(body.rootCauseSummary || 'Contained, decontaminated, and reconciled').trim();
          const signed = signCertificate(s, 'BSIN1', {
            type: 'BIOSEC_INCIDENT_CLOSED',
            incidentId: target.id,
            facilityId: target.facilityId,
            fsapForm3Number: target.fsapForm3Number,
            esig,
          });
          target.certificate = signed.token;
          appendAudit(s, {
            action: 'INCIDENT_CLOSED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.bioRegion,
            resourceType: 'incident',
            resourceId: target.id,
            summary: `Closed biosecurity incident ${target.id} and sealed Ed25519 BSIN1 certificate`,
          });
          return { incident: target, certificate: signed.token, kid: signed.kid };
        });
        await notifyAsync('incident.closed', { incidentId: out.incident.id }, out.incident.bioRegion);
        return sendJson(res, 200, out);
      }

      // DNA Synthesizer & Bioreactor OEM Vendors
      if (method === 'GET' && pathname === '/api/vendors') {
        const actor = requireAuth(req, 'vendors:read');
        const list = (store.getState().bioVendors || []).filter((v) => canAccessBioRegion(actor, v.bioRegion));
        return sendJson(res, 200, { vendors: list });
      }

      if (method === 'POST' && pathname === '/api/vendors') {
        const actor = requireAuth(req, 'vendors:write');
        const body = await readJsonBody(req);
        const st = store.getState();
        const fac = findFacilityOr404(st, body.facilityId);
        requireRegionAccess(actor, fac.bioRegion);
        const vendorName = String(body.vendorName || '').trim();
        if (!vendorName) return sendJson(res, 400, { error: 'vendorName is required', code: 'VALIDATION_ERROR' });

        const rec = store.mutate((s) => {
          const item = {
            id: randomId('vnd'),
            facilityId: fac.id,
            bioRegion: fac.bioRegion,
            vendorName,
            suppliesDnaSynthesizers: Boolean(body.suppliesDnaSynthesizers ?? true),
            hhsScreeningCompliant: Boolean(body.hhsScreeningCompliant),
            signedFirmwareSbom: Boolean(body.signedFirmwareSbom),
            noCloudTelemetryCertified: Boolean(body.noCloudTelemetryCertified),
            status: 'PENDING_REVIEW',
            certificate: null,
            createdBy: actor.id,
            approvedBy: null,
            createdAt: new Date().toISOString(),
            approvedAt: null,
          };
          s.bioVendors.unshift(item);
          appendAudit(s, {
            action: 'VENDOR_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.bioRegion,
            resourceType: 'vendor',
            resourceId: item.id,
            summary: `Registered bio-equipment/DNA vendor "${item.vendorName}"`,
          });
          return item;
        });
        return sendJson(res, 201, { vendor: rec });
      }

      const vndApproveMatch = pathname.match(/^\/api\/vendors\/([^/]+)\/approve$/);
      if (method === 'POST' && vndApproveMatch) {
        const actor = requireAuth(req, 'vendors:approve');
        const body = await readJsonBody(req);
        const vndId = decodeURIComponent(vndApproveMatch[1]);
        const st = store.getState();
        const existing = (st.bioVendors || []).find((v) => v.id === vndId);
        if (!existing) return sendJson(res, 404, { error: 'Vendor not found', code: 'VENDOR_NOT_FOUND' });
        requireRegionAccess(actor, existing.bioRegion);

        if (existing.createdBy === actor.id) {
          return sendJson(res, 409, { error: 'Dual-control SoD violation: creator cannot self-approve vendor', code: 'SOD_VIOLATION' });
        }
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'BIOSYNTH_BIOREACTOR_VENDOR_APPROVED', [
          'BIOSYNTH_BIOREACTOR_VENDOR_APPROVED',
        ]);

        const suppliesDnaSynthesizers =
          body.suppliesDnaSynthesizers !== undefined ? Boolean(body.suppliesDnaSynthesizers) : existing.suppliesDnaSynthesizers;
        const hhsScreeningCompliant =
          body.hhsScreeningCompliant !== undefined ? Boolean(body.hhsScreeningCompliant) : existing.hhsScreeningCompliant;
        if (suppliesDnaSynthesizers && !hhsScreeningCompliant) {
          return sendJson(res, 409, {
            error: 'DNA Synthesizer OEM requires HHS / IGSC sequence-screening compliance attestation before approval',
            code: 'HHS_SCREENING_ATTESTATION_REQUIRED',
          });
        }

        const out = store.mutate((s) => {
          const target = s.bioVendors.find((v) => v.id === vndId);
          target.suppliesDnaSynthesizers = suppliesDnaSynthesizers;
          target.hhsScreeningCompliant = hhsScreeningCompliant;
          if (body.signedFirmwareSbom !== undefined) target.signedFirmwareSbom = Boolean(body.signedFirmwareSbom);
          if (body.noCloudTelemetryCertified !== undefined) {
            target.noCloudTelemetryCertified = Boolean(body.noCloudTelemetryCertified);
          }
          target.status = 'APPROVED';
          target.approvedBy = actor.id;
          target.approvedAt = esig.signedAt;
          const signed = signCertificate(s, 'BSVN1', {
            type: 'BIOSEC_VENDOR_APPROVED',
            vendorId: target.id,
            facilityId: target.facilityId,
            vendorName: target.vendorName,
            esig,
          });
          target.certificate = signed.token;
          appendAudit(s, {
            action: 'VENDOR_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.bioRegion,
            resourceType: 'vendor',
            resourceId: target.id,
            summary: `Approved bio-equipment/DNA vendor "${target.vendorName}" and sealed Ed25519 BSVN1 certificate`,
          });
          return { vendor: target, certificate: signed.token, kid: signed.kid };
        });
        await notifyAsync('vendor.approved', { vendorId: out.vendor.id }, out.vendor.bioRegion);
        return sendJson(res, 200, out);
      }

      // Waivers (Non-Waivable Statutory Guard + Bounded Compensating Waivers)
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:read');
        const list = (store.getState().waivers || []).filter((w) => canAccessBioRegion(actor, w.bioRegion));
        return sendJson(res, 200, { waivers: list });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:write');
        const body = await readJsonBody(req);
        const st = store.getState();
        const fac = findFacilityOr404(st, body.facilityId);
        requireRegionAccess(actor, fac.bioRegion);

        const waivedRef = String(body.waivedRef || '').trim().toUpperCase();
        if (!waivedRef) return sendJson(res, 400, { error: 'waivedRef is required', code: 'VALIDATION_ERROR' });
        if (NON_WAIVABLE_CODES.has(waivedRef)) {
          return sendJson(res, 403, {
            error: `Statutory biosecurity control "${waivedRef}" cannot be waived under 42 CFR Part 73 (§73.12 / §73.19)`,
            code: 'NON_WAIVABLE_STATUTORY_CONTROL',
          });
        }
        const compensatingMeasures = String(body.compensatingMeasures || '').trim();
        if (compensatingMeasures.length < 15) {
          return sendJson(res, 400, {
            error: 'compensatingMeasures (>=15 chars) is required for biorisk compensating waiver',
            code: 'VALIDATION_ERROR',
          });
        }
        const days = Math.min(90, Math.max(1, Number(body.durationDays || 30)));
        const expiresAt = body.expiresAt || new Date(Date.now() + days * 24 * 3600 * 1000).toISOString();

        const rec = store.mutate((s) => {
          const item = {
            id: randomId('wav'),
            facilityId: fac.id,
            bioRegion: fac.bioRegion,
            waivedRef,
            compensatingMeasures,
            expiresAt,
            status: 'PENDING',
            certificate: null,
            createdBy: actor.id,
            approvedBy: null,
            createdAt: new Date().toISOString(),
            approvedAt: null,
          };
          s.waivers.unshift(item);
          appendAudit(s, {
            action: 'WAIVER_REQUESTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.bioRegion,
            resourceType: 'waiver',
            resourceId: item.id,
            summary: `Requested temporary biorisk compensating waiver for ${waivedRef}`,
          });
          return item;
        });
        return sendJson(res, 201, { waiver: rec });
      }

      const wavApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && wavApproveMatch) {
        const actor = requireAuth(req, 'waivers:approve');
        const body = await readJsonBody(req);
        const wavId = decodeURIComponent(wavApproveMatch[1]);
        const st = store.getState();
        const existing = (st.waivers || []).find((w) => w.id === wavId);
        if (!existing) return sendJson(res, 404, { error: 'Waiver not found', code: 'WAIVER_NOT_FOUND' });
        requireRegionAccess(actor, existing.bioRegion);

        if (existing.createdBy === actor.id) {
          return sendJson(res, 409, { error: 'Dual-control SoD violation: creator cannot self-approve waiver', code: 'SOD_VIOLATION' });
        }
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'BIORISK_COMPENSATING_WAIVER_APPROVED', [
          'BIORISK_COMPENSATING_WAIVER_APPROVED',
        ]);

        const out = store.mutate((s) => {
          const target = s.waivers.find((w) => w.id === wavId);
          target.status = 'APPROVED';
          target.approvedBy = actor.id;
          target.approvedAt = esig.signedAt;
          const signed = signCertificate(s, 'BSWA1', {
            type: 'BIOSEC_COMPENSATING_WAIVER_APPROVED',
            waiverId: target.id,
            facilityId: target.facilityId,
            waivedRef: target.waivedRef,
            expiresAt: target.expiresAt,
            esig,
          });
          target.certificate = signed.token;
          appendAudit(s, {
            action: 'WAIVER_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.bioRegion,
            resourceType: 'waiver',
            resourceId: target.id,
            summary: `Approved compensating waiver for ${target.waivedRef} and sealed Ed25519 BSWA1 certificate`,
          });
          return { waiver: target, certificate: signed.token, kid: signed.kid };
        });
        return sendJson(res, 200, out);
      }

      // Governance FSAP Containment Freeze & Signed Biorisk Posture Radar
      if (method === 'GET' && pathname === '/api/governance/freezes') {
        requireAuth(req, 'overview:read');
        return sendJson(res, 200, { freezes: store.getState().freezes || [] });
      }

      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, 'governance:freeze');
        const body = await readJsonBody(req);
        const facilityId = String(body.facilityId || 'ALL');
        const reason = String(body.reason || 'CDC/USDA FSAP Biorisk Containment Freeze').trim();
        const rec = store.mutate((s) => {
          const item = {
            id: randomId('frz'),
            facilityId,
            reason,
            active: true,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
            releasedAt: null,
          };
          s.freezes.unshift(item);
          appendAudit(s, {
            action: 'GOVERNANCE_FREEZE_ACTIVATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'freeze',
            resourceId: item.id,
            summary: `Activated FSAP biorisk freeze on ${facilityId}: ${reason}`,
          });
          return item;
        });
        await notifyAsync('governance.freeze', { freezeId: rec.id, facilityId: rec.facilityId }, 'ALL');
        return sendJson(res, 201, { freeze: rec });
      }

      const freezeReleaseMatch = pathname.match(/^\/api\/governance\/freeze\/([^/]+)\/release$/);
      if (method === 'POST' && freezeReleaseMatch) {
        const actor = requireAuth(req, 'governance:freeze');
        const frzId = decodeURIComponent(freezeReleaseMatch[1]);
        const st = store.getState();
        if (!(st.freezes || []).some((f) => f.id === frzId)) {
          return sendJson(res, 404, { error: 'Freeze record not found', code: 'FREEZE_NOT_FOUND' });
        }
        const rec = store.mutate((s) => {
          const f = s.freezes.find((x) => x.id === frzId);
          f.active = false;
          f.releasedAt = new Date().toISOString();
          f.releasedBy = actor.id;
          appendAudit(s, {
            action: 'GOVERNANCE_FREEZE_RELEASED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'freeze',
            resourceId: f.id,
            summary: `Released FSAP biorisk freeze on ${f.facilityId}`,
          });
          return f;
        });
        return sendJson(res, 200, { freeze: rec });
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, 'radar:run');
        const body = await readJsonBody(req);
        const st = store.getState();
        const cooldownMs = 24 * 3600 * 1000;
        if (
          !body.force &&
          st.lastRadarRunAt &&
          Date.now() - new Date(st.lastRadarRunAt).getTime() < cooldownMs
        ) {
          return sendJson(res, 429, {
            error: 'Biorisk posture radar is within 24-hour cooldown window (pass force: true to override)',
            code: 'RADAR_COOLDOWN',
            lastRadarRunAt: st.lastRadarRunAt,
          });
        }
        const run = store.mutate((s) => {
          const r = runBioRadar(s, actor);
          appendAudit(s, {
            action: 'RADAR_EXECUTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: actor.regionScope,
            resourceType: 'radar',
            resourceId: r.id,
            summary: `Executed signed BioSecForge Biorisk Radar (BSPR1) — ${r.alertsCount} alerts`,
          });
          return r;
        });
        await notifyAsync('radar.completed', { radarId: run.id, alertsCount: run.alertsCount }, actor.regionScope);
        return sendJson(res, 200, run);
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, 'keys:rotate');
        const nextKey = store.mutate((s) => {
          const k = rotateSigningKey(s, actor);
          appendAudit(s, {
            action: 'SIGNING_KEY_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'jwks',
            resourceId: k.kid,
            summary: `Rotated Ed25519 JWKS signing key to ${k.kid} (previous key retained)`,
          });
          return k;
        });
        return sendJson(res, 200, { activeKid: nextKey.kid, jwks: getJwksDocument(store.getState()) });
      }

      // 10-Year AES-256-GCM AAD Biorisk Security Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:read');
        const st = store.getState();
        const list = ((st.vault && st.vault.records) || [])
          .filter((r) => canAccessBioRegion(actor, r.bioRegion))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, { activeKekId: st.vault && st.vault.activeKekId, records: list });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:write');
        const body = await readJsonBody(req);
        const st = store.getState();
        let bioRegion = String(body.bioRegion || 'US_CDC_FSAP').toUpperCase();
        if (body.facilityId && body.facilityId !== 'global') {
          const fac = findFacilityOr404(st, body.facilityId);
          bioRegion = fac.bioRegion;
        }
        requireRegionAccess(actor, bioRegion);
        const meta = store.mutate((s) => {
          const m = storeVaultDocument(s, { ...body, bioRegion }, actor);
          appendAudit(s, {
            action: 'VAULT_DOCUMENT_STORED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: bioRegion,
            resourceType: 'vault',
            resourceId: m.id,
            summary: `Encrypted 10-yr AES-256-GCM biorisk document "${m.title}"`,
          });
          return m;
        });
        return sendJson(res, 201, { record: meta });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, 'vault:rotate');
        const result = store.mutate((s) => {
          const r = rotateVaultKek(s, actor);
          appendAudit(s, {
            action: 'VAULT_KEK_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'vault',
            resourceId: r.newKekId,
            summary: `Rotated biorisk vault KEK and rewrapped ${r.rewrapped} active DEK(s)`,
          });
          return r;
        });
        return sendJson(res, 200, result);
      }

      const vaultDecMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'GET' && vaultDecMatch) {
        const actor = requireAuth(req, 'vault:decrypt');
        const recId = decodeURIComponent(vaultDecMatch[1]);
        const st = store.getState();
        const rawRec = ((st.vault && st.vault.records) || []).find((r) => r.id === recId);
        if (rawRec) requireRegionAccess(actor, rawRec.bioRegion);
        const doc = decryptVaultDocument(st, recId);
        return sendJson(res, 200, { document: doc });
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, 'vault:hold');
        const body = await readJsonBody(req);
        const recId = decodeURIComponent(vaultHoldMatch[1]);
        const meta = store.mutate((s) => {
          const m = setVaultLegalHold(s, recId, body.legalHold !== undefined ? body.legalHold : true, body.reason);
          appendAudit(s, {
            action: 'VAULT_LEGAL_HOLD_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: m.bioRegion,
            resourceType: 'vault',
            resourceId: m.id,
            summary: `Set biorisk legalHold=${m.legalHold} on ${m.id}`,
          });
          return m;
        });
        return sendJson(res, 200, { record: meta });
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, 'vault:shred');
        const body = await readJsonBody(req);
        const recId = decodeURIComponent(vaultShredMatch[1]);
        const meta = store.mutate((s) => {
          const m = shredVaultDocument(s, recId, { overrideRetention: Boolean(body.overrideRetention) });
          appendAudit(s, {
            action: 'VAULT_DOCUMENT_SHREDDED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: m.bioRegion,
            resourceType: 'vault',
            resourceId: m.id,
            summary: `Cryptographically shredded biorisk vault document ${m.id}`,
          });
          return m;
        });
        return sendJson(res, 200, { record: meta });
      }

      // Portal Invite Admin
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requireAuth(req, 'portal:admin');
        const list = (store.getState().portalInvites || []).map(({ pinHash, ...rest }) => rest);
        return sendJson(res, 200, { invites: list });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        const st = store.getState();
        const fac = findFacilityOr404(st, body.facilityId);
        const code = String(body.code || `FSAP-${Date.now().toString(36).toUpperCase()}`).trim().toUpperCase();
        const pin = String(body.pin || '731999').trim();
        const invite = store.mutate((s) => {
          const rec = {
            id: randomId('inv'),
            code,
            pinHash: hashSecretPin(pin),
            facilityId: fac.id,
            bioRegion: fac.bioRegion,
            partnerType: String(body.partnerType || 'CDC_USDA_FSAP_INSPECTOR').toUpperCase(),
            partnerName: String(body.partnerName || 'External CDC/USDA FSAP Inspector').trim(),
            status: 'ACTIVE',
            expiresAt: body.expiresAt || new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString(),
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          s.portalInvites.unshift(rec);
          appendAudit(s, {
            action: 'PORTAL_INVITE_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: fac.bioRegion,
            resourceType: 'portal_invite',
            resourceId: rec.id,
            summary: `Issued zero-leakage portal invite ${rec.code} for ${rec.partnerName}`,
          });
          const { pinHash, ...safe } = rec;
          return safe;
        });
        return sendJson(res, 201, { invite });
      }

      const invRevokeMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && invRevokeMatch) {
        const actor = requireAuth(req, 'portal:admin');
        const invId = decodeURIComponent(invRevokeMatch[1]);
        const st = store.getState();
        if (!(st.portalInvites || []).some((i) => i.id === invId)) {
          return sendJson(res, 404, { error: 'Portal invite not found', code: 'INVITE_NOT_FOUND' });
        }
        const safe = store.mutate((s) => {
          const target = s.portalInvites.find((i) => i.id === invId);
          target.status = 'REVOKED';
          target.revokedAt = new Date().toISOString();
          appendAudit(s, {
            action: 'PORTAL_INVITE_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.bioRegion,
            resourceType: 'portal_invite',
            resourceId: target.id,
            summary: `Revoked external portal invite ${target.code}`,
          });
          const { pinHash, ...rest } = target;
          return rest;
        });
        return sendJson(res, 200, { invite: safe });
      }

      // Webhooks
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
        const hook = store.mutate((s) => {
          const h = createWebhook(s, body, { allowLoopback: allowLoopbackWebhooks });
          appendAudit(s, {
            action: 'WEBHOOK_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook',
            resourceId: h.id,
            summary: `Registered webhook "${h.name}" -> ${h.url}`,
          });
          return h;
        });
        return sendJson(res, 201, { webhook: hook });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, 'webhooks:write');
        const whId = decodeURIComponent(whRotateMatch[1]);
        const hook = store.mutate((s) => {
          const h = rotateWebhookSecret(s, whId);
          appendAudit(s, {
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

      // Raw UTF-8 BOM Formula-Safe CSV Exports
      if (method === 'GET' && pathname === '/api/exports/lab-ot-assets.csv') {
        const actor = requireAuth(req, 'exports:read');
        return sendText(res, 200, 'text/csv; charset=utf-8', exportLabOtAssetsCsv(store.getState(), actor.regionScope));
      }

      if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
        const actor = requireAuth(req, 'exports:read');
        return sendText(res, 200, 'text/csv; charset=utf-8', exportIncidentsCsv(store.getState(), actor.regionScope));
      }

      // Tamper-Evident Audit Chain
      if (method === 'GET' && pathname === '/api/audit-log') {
        requireAuth(req, 'audit:read');
        const log = store.getState().auditLog || [];
        return sendJson(res, 200, {
          verification: verifyAuditChain(log),
          entries: log.slice(-100).reverse(),
        });
      }

      return sendJson(res, 404, { error: `Unknown API route ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
      });
    }
  });

  function shutdown() {
    sseHub.closeAll();
    if (typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
    return new Promise((resolve) => {
      server.close(() => resolve());
    });
  }

  return {
    server,
    store,
    sseHub,
    shutdown,
    listen(port = Number(process.env.BIOSECFORGE_PORT || 3121), host = '127.0.0.1') {
      return new Promise((resolve) => {
        server.listen(port, host, () => {
          const addr = server.address();
          resolve({ port: addr.port, host: addr.address, url: `http://${addr.address}:${addr.port}` });
        });
      });
    },
  };
}

if (require.main === module) {
  const instance = createBioSecForgeServer();
  instance.listen().then(({ url }) => {
    console.log(`BioSecForge CDC/USDA FSAP 42 CFR Part 73 & HHS DNA Screening Studio listening on ${url}`);
  });
}

module.exports = { createBioSecForgeServer };
