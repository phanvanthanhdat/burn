'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { AtomicStore } = require('./store');
const { createInitialState } = require('./seed');
const { SseHub } = require('./sse-hub');
const {
  assertNoPrototypePollution,
  getJwksDocument,
  rotateSigningKey,
  verifyPortalToken,
  appendAudit,
  verifyAuditChain,
  authenticateActor,
  hasPermission,
  canAccessRegion,
} = require('./security');
const {
  CIP_CONTROL_CATALOG,
  validateNcrId,
  validateEspId,
  validateBesAssetId,
  classifyBesImpact,
  evaluatePatchSla,
  evaluateAccessRevocation,
  evaluateBaselineChange,
  evaluateCip008IncidentSla,
  evaluateSupplyChainVendor,
  computeFercPenaltyExposure,
} = require('./nerc-engine');
const {
  getFacilityOrThrow,
  enforceRegionScope,
  createFacility,
  certifyBesClassification,
  updateControlStatus,
  createPatchAssessment,
  approvePatchOrMitigation,
  createAccessRevocation,
  attestAccessRevocation,
  submitBaselineRecord,
  approveBaselineRecord,
  createCip008Incident,
  closeCip008Incident,
  createSupplyChainVendor,
  approveSupplyChainVendor,
  createTfeWaiver,
  approveTfeWaiver,
  setGovernanceFreeze,
  evaluateFacilityGate,
  runPostureRadar,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalTokenJti,
  revokePortalInvite,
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
  exportFacilitiesCsv,
  exportPatchesCsv,
  exportRevocationsCsv,
  exportBaselinesCsv,
  exportIncidentsCsv,
  buildRsawBundle,
  renderRsawDossierHtml,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const STATIC_FILES = {
  '/': { file: 'index.html', contentType: 'text/html; charset=utf-8' },
  '/index.html': { file: 'index.html', contentType: 'text/html; charset=utf-8' },
  '/portal': { file: 'portal.html', contentType: 'text/html; charset=utf-8' },
  '/portal.html': { file: 'portal.html', contentType: 'text/html; charset=utf-8' },
  '/styles.css': { file: 'styles.css', contentType: 'text/css; charset=utf-8' },
  '/app.js': { file: 'app.js', contentType: 'application/javascript; charset=utf-8' },
  '/portal.js': { file: 'portal.js', contentType: 'application/javascript; charset=utf-8' },
  '/widget.js': { file: 'widget.js', contentType: 'application/javascript; charset=utf-8' },
};

function setSecurityHeaders(res, isHtml = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (isHtml) {
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    );
  }
}

function sendJson(res, statusCode, data) {
  setSecurityHeaders(res, false);
  const body = JSON.stringify(data);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendText(res, statusCode, body, contentType, extraHeaders = {}) {
  setSecurityHeaders(res, contentType.startsWith('text/html'));
  const buf = Buffer.from(body, 'utf8');
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(buf);
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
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
      if (chunks.length === 0) return resolve({});
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') {
          reject(err);
          return;
        }
        const bad = new Error('Malformed JSON payload');
        bad.status = 400;
        bad.code = 'INVALID_JSON';
        reject(bad);
      }
    });
    req.on('error', reject);
  });
}

function createServer(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'nercforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  function requireActor(req, permission) {
    const state = store.getState();
    const apiKey =
      req.headers['x-api-key'] ||
      (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
        ? req.headers.authorization.slice(7).trim()
        : '');
    const actor = authenticateActor(state, apiKey);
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

  async function dispatchEvent(eventName, payload, regionScope = 'ALL') {
    sseHub.broadcast(eventName, payload, regionScope);
    const deliveries = await emitWebhookEvent(store.getState(), eventName, payload, {
      allowLoopback: allowLoopbackWebhooks,
    });
    if (deliveries.length > 0) store.save();
    return deliveries;
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || '/', 'http://127.0.0.1');
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();

    try {
      // Static assets
      if (method === 'GET' && STATIC_FILES[pathname]) {
        const entry = STATIC_FILES[pathname];
        const filePath = path.join(PUBLIC_DIR, entry.file);
        const content = fs.readFileSync(filePath, 'utf8');
        sendText(res, 200, content, entry.contentType);
        return;
      }

      // Public Health & JWKS
      if (method === 'GET' && pathname === '/health') {
        const state = store.getState();
        const audit = verifyAuditChain(state.auditLog || []);
        sendJson(res, 200, {
          status: 'ok',
          product: 'NERCForge',
          version: state.version || '1.0.0',
          standards: [
            'NERC CIP-002-5.1a',
            'CIP-003-8',
            'CIP-004-7',
            'CIP-005-7',
            'CIP-006-6',
            'CIP-007-6',
            'CIP-008-6',
            'CIP-010-4',
            'CIP-011-3',
            'CIP-013-2',
          ],
          facilities: (state.facilities || []).length,
          auditChainValid: audit.valid,
          ts: new Date().toISOString(),
        });
        return;
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        sendJson(res, 200, getJwksDocument(store.getState()));
        return;
      }

      // Public zero-leakage posture widget endpoint
      const pubPostureMatch = pathname.match(/^\/api\/public\/posture\/([^/]+)$/);
      if (method === 'GET' && pubPostureMatch) {
        const facilityId = decodeURIComponent(pubPostureMatch[1]);
        const state = store.getState();
        const fac = getFacilityOrThrow(state, facilityId);
        const gate = evaluateFacilityGate(state, facilityId);
        sendJson(res, 200, {
          facilityId: fac.id,
          facilityName: fac.name,
          regionalEntity: fac.regionalEntity,
          ncrId: fac.ncrId,
          espId: fac.espId,
          impactRating: fac.classification.impactRating,
          cipSeniorManagerCertified: fac.cipSeniorManagerCertified,
          decision: gate.decision,
          readinessScore: gate.readinessScore,
          openBlockersCount: gate.blockers.length,
          evaluatedAt: gate.evaluatedAt,
        });
        return;
      }

      // Zero-Leakage Regional Entity / FERC / OT Vendor Portal endpoints
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const authResult = store.mutate((st) => {
          const resAuth = authenticatePortalInvite(st, body.inviteId, body.pin);
          appendAudit(st, {
            action: 'PORTAL_AUTH_SUCCESS',
            actorId: body.inviteId,
            actorRole: resAuth.portalRole,
            regionScope: 'ALL',
            resourceType: 'portal',
            resourceId: resAuth.facilityId,
            summary: `Authenticated ${resAuth.portalRole} portal session for ${resAuth.facilityId}`,
          });
          return resAuth;
        });
        sendJson(res, 200, authResult);
        return;
      }

      if (pathname.startsWith('/api/portal/')) {
        const state = store.getState();
        const portalToken =
          req.headers['x-portal-token'] ||
          (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
            ? req.headers.authorization.slice(7).trim()
            : '');
        const verified = verifyPortalToken(state, portalToken);
        if (!verified.valid) {
          sendJson(res, 401, {
            error: `Portal session rejected: ${verified.reason}`,
            code: 'PORTAL_UNAUTHORIZED',
          });
          return;
        }
        const { payload, invite } = verified;

        if (method === 'GET' && pathname === '/api/portal/dossier') {
          const fac = getFacilityOrThrow(state, invite.facilityId);
          const gate = evaluateFacilityGate(state, fac.id);
          const patches = (state.patches || [])
            .filter((p) => p.facilityId === fac.id)
            .map((p) => ({
              id: p.id,
              besAssetId: p.besAssetId,
              advisoryId: p.advisoryId,
              cveId: p.cveId,
              status: p.status,
              slaStatus: evaluatePatchSla(p).complianceStatus,
              certificate: p.certificate,
            }));
          const baselines = (state.baselines || [])
            .filter((b) => b.facilityId === fac.id)
            .map((b) => ({
              id: b.id,
              besAssetId: b.besAssetId,
              osFirmwareVersion: b.osFirmwareVersion,
              isTransientCyberAsset: b.isTransientCyberAsset,
              driftDetected: b.evaluation ? b.evaluation.driftDetected : false,
              status: b.status,
              certificate: b.certificate,
            }));
          const vendors = (state.vendors || [])
            .filter((v) => v.facilityId === fac.id)
            .map((v) => ({
              id: v.id,
              vendorName: v.vendorName,
              productLine: v.productLine,
              score: v.evaluation ? v.evaluation.score : 0,
              status: v.status,
              certificate: v.certificate,
            }));

          // Strictly zero-leakage: no apiKeys, no BCSI vault ciphertexts, no other facilities, no internal secrets
          sendJson(res, 200, {
            recipientName: invite.recipientName,
            portalRole: invite.portalRole,
            facility: {
              id: fac.id,
              name: fac.name,
              organizationName: fac.organizationName,
              regionalEntity: fac.regionalEntity,
              functionalRole: fac.functionalRole,
              ncrId: fac.ncrId,
              espId: fac.espId,
              impactRating: fac.classification.impactRating,
              cipSeniorManagerCertified: fac.cipSeniorManagerCertified,
              certificationCertificate: fac.certificationCertificate,
            },
            gate,
            patchSummaries: patches,
            baselineSummaries: baselines,
            vendorSummaries: vendors,
            jwks: getJwksDocument(state),
          });
          return;
        }

        if (method === 'POST' && pathname === '/api/portal/vendor-submission') {
          const body = await readJsonBody(req);
          const created = store.mutate((st) =>
            createSupplyChainVendor(
              st,
              {
                facilityId: invite.facilityId,
                vendorName: body.vendorName || invite.recipientName,
                productLine: body.productLine || 'BES Protective Relay / OT Control Module',
                incidentNotificationClause: Boolean(body.incidentNotificationClause),
                coordinatedResponseClause: Boolean(body.coordinatedResponseClause),
                accessRevocationNoticeClause: Boolean(body.accessRevocationNoticeClause),
                vulnDisclosureClause: Boolean(body.vulnDisclosureClause),
                softwareIntegrityClause: Boolean(body.softwareIntegrityClause),
                vendorRemoteAccessClause: Boolean(body.vendorRemoteAccessClause),
              },
              { id: invite.id, role: invite.portalRole, regionScope: invite.regionalEntity }
            )
          );
          await dispatchEvent(
            'vendor.portal_submitted',
            { vendorId: created.id, facilityId: invite.facilityId },
            invite.regionalEntity
          );
          sendJson(res, 201, { vendor: created });
          return;
        }

        if (method === 'POST' && pathname === '/api/portal/logout') {
          const result = store.mutate((st) => revokePortalTokenJti(st, payload.jti, invite.id));
          sendJson(res, 200, result);
          return;
        }
      }

      // SSE Stream
      if (method === 'GET' && pathname === '/api/stream') {
        const keyFromQuery = urlObj.searchParams.get('apiKey');
        if (keyFromQuery && !req.headers['x-api-key']) {
          req.headers['x-api-key'] = keyFromQuery;
        }
        const actor = requireActor(req, 'overview:read');
        setSecurityHeaders(res, false);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, actor);
        return;
      }

      // Catalogs & deterministic engineering calculators
      if (method === 'GET' && pathname === '/api/catalog/controls') {
        requireActor(req, 'controls:read');
        sendJson(res, 200, { catalog: CIP_CONTROL_CATALOG });
        return;
      }

      if (method === 'POST' && pathname === '/api/tools/validate-ids') {
        requireActor(req, 'overview:read');
        const body = await readJsonBody(req);
        sendJson(res, 200, {
          ncrId: body.ncrId !== undefined ? validateNcrId(body.ncrId) : null,
          espId: body.espId !== undefined ? validateEspId(body.espId) : null,
          besAssetId: body.besAssetId !== undefined ? validateBesAssetId(body.besAssetId) : null,
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/tools/classify-bes') {
        requireActor(req, 'facilities:read');
        const body = await readJsonBody(req);
        sendJson(res, 200, classifyBesImpact(body));
        return;
      }

      if (method === 'POST' && pathname === '/api/tools/check-baseline') {
        requireActor(req, 'baselines:read');
        const body = await readJsonBody(req);
        sendJson(res, 200, evaluateBaselineChange(body, body.impactRating || 'HIGH'));
        return;
      }

      // Executive Overview
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireActor(req, 'overview:read');
        const state = store.getState();
        const facilities = (state.facilities || []).filter((f) => canAccessRegion(actor, f.regionalEntity));
        const facIds = new Set(facilities.map((f) => f.id));
        const gates = facilities.map((f) => evaluateFacilityGate(state, f.id));
        const patches = (state.patches || []).filter((p) => facIds.has(p.facilityId));
        const revocations = (state.revocations || []).filter((r) => facIds.has(r.facilityId));
        const baselines = (state.baselines || []).filter((b) => facIds.has(b.facilityId));
        const incidents = (state.incidents || []).filter((i) => facIds.has(i.facilityId));
        const openIncidents = incidents.filter((i) => i.status !== 'CLOSED');
        const openViolations = gates.reduce((acc, g) => acc + g.blockers.length, 0);
        const fercExposure = computeFercPenaltyExposure(facilities, openViolations, openIncidents);
        const auditIntegrity = verifyAuditChain(state.auditLog || []);

        sendJson(res, 200, {
          actor: { id: actor.id, name: actor.name, role: actor.role, regionScope: actor.regionScope },
          governance: state.governance,
          kpis: {
            facilitiesTotal: facilities.length,
            facilitiesPassing: gates.filter((g) => g.decision === 'PASS').length,
            facilitiesBlocked: gates.filter((g) => g.decision === 'BLOCKED').length,
            facilitiesFrozen: gates.filter((g) => g.decision === 'FROZEN').length,
            overduePatches35d: patches.filter((p) => evaluatePatchSla(p).slaBreached).length,
            openRevocations24h: revocations.filter((r) => r.status === 'PENDING_ATTESTATION' || !evaluateAccessRevocation(r).compliant).length,
            driftedBaselines: baselines.filter((b) => b.evaluation && b.evaluation.driftDetected && b.status !== 'APPROVED').length,
            openCip008Incidents: openIncidents.length,
            overdueEisacIncidents: openIncidents.filter((i) => evaluateCip008IncidentSla(i).slaBreached).length,
            vaultRecords: ((state.vault && state.vault.records) || []).filter((r) => !r.shredded).length,
          },
          fercExposure,
          gates,
          lastRadarRunAt: state.lastRadarRunAt,
          auditIntegrity,
        });
        return;
      }

      // BES Facilities (CIP-002)
      if (method === 'GET' && pathname === '/api/facilities') {
        const actor = requireActor(req, 'facilities:read');
        const state = store.getState();
        const facilities = (state.facilities || [])
          .filter((f) => canAccessRegion(actor, f.regionalEntity))
          .map((f) => ({ ...f, gate: evaluateFacilityGate(state, f.id) }));
        sendJson(res, 200, { facilities });
        return;
      }

      if (method === 'POST' && pathname === '/api/facilities') {
        const actor = requireActor(req, 'facilities:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => createFacility(st, body, actor));
        await dispatchEvent(
          'facility.created',
          { facilityId: created.id, ncrId: created.ncrId, impactRating: created.classification.impactRating },
          created.regionalEntity
        );
        sendJson(res, 201, { facility: created });
        return;
      }

      const facGateMatch = pathname.match(/^\/api\/facilities\/([^/]+)\/gate$/);
      if (method === 'GET' && facGateMatch) {
        const actor = requireActor(req, 'facilities:read');
        const facilityId = decodeURIComponent(facGateMatch[1]);
        const state = store.getState();
        const fac = getFacilityOrThrow(state, facilityId);
        enforceRegionScope(actor, fac.regionalEntity);
        sendJson(res, 200, evaluateFacilityGate(state, facilityId));
        return;
      }

      const facCertMatch = pathname.match(/^\/api\/facilities\/([^/]+)\/certify$/);
      if (method === 'POST' && facCertMatch) {
        const actor = requireActor(req, 'facilities:certify');
        const facilityId = decodeURIComponent(facCertMatch[1]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => certifyBesClassification(st, facilityId, body, actor));
        await dispatchEvent(
          'facility.certified',
          { facilityId, impactRating: result.facility.classification.impactRating },
          result.facility.regionalEntity
        );
        sendJson(res, 200, result);
        return;
      }

      const facBundleMatch = pathname.match(/^\/api\/facilities\/([^/]+)\/rsaw-bundle$/);
      if (method === 'GET' && facBundleMatch) {
        const actor = requireActor(req, 'exports:read');
        const facilityId = decodeURIComponent(facBundleMatch[1]);
        const state = store.getState();
        const fac = getFacilityOrThrow(state, facilityId);
        enforceRegionScope(actor, fac.regionalEntity);
        sendJson(res, 200, buildRsawBundle(state, facilityId));
        return;
      }

      const facDossierMatch = pathname.match(/^\/api\/facilities\/([^/]+)\/dossier\.html$/);
      if (method === 'GET' && facDossierMatch) {
        const actor = requireActor(req, 'exports:read');
        const facilityId = decodeURIComponent(facDossierMatch[1]);
        const state = store.getState();
        const fac = getFacilityOrThrow(state, facilityId);
        enforceRegionScope(actor, fac.regionalEntity);
        sendText(res, 200, renderRsawDossierHtml(state, facilityId), 'text/html; charset=utf-8');
        return;
      }

      // CIP Controls
      if (method === 'GET' && pathname === '/api/controls') {
        const actor = requireActor(req, 'controls:read');
        const facilityId = urlObj.searchParams.get('facilityId');
        let controls = (store.getState().controls || []).filter((c) => canAccessRegion(actor, c.regionalEntity));
        if (facilityId) controls = controls.filter((c) => c.facilityId === facilityId);
        sendJson(res, 200, { controls });
        return;
      }

      const ctlMatch = pathname.match(/^\/api\/controls\/([^/]+)$/);
      if ((method === 'PATCH' || method === 'PUT') && ctlMatch) {
        const actor = requireActor(req, 'controls:write');
        const controlId = decodeURIComponent(ctlMatch[1]);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => updateControlStatus(st, controlId, body, actor));
        await dispatchEvent(
          'control.updated',
          { controlId: updated.id, code: updated.code, status: updated.status },
          updated.regionalEntity
        );
        sendJson(res, 200, { control: updated });
        return;
      }

      // CIP-007 35-Day Patches
      if (method === 'GET' && pathname === '/api/patches') {
        const actor = requireActor(req, 'patches:read');
        const facilityId = urlObj.searchParams.get('facilityId');
        let patches = (store.getState().patches || [])
          .filter((p) => canAccessRegion(actor, p.regionalEntity))
          .map((p) => ({ ...p, sla: evaluatePatchSla(p) }));
        if (facilityId) patches = patches.filter((p) => p.facilityId === facilityId);
        sendJson(res, 200, { patches });
        return;
      }

      if (method === 'POST' && pathname === '/api/patches') {
        const actor = requireActor(req, 'patches:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => createPatchAssessment(st, body, actor));
        await dispatchEvent(
          'patch.logged',
          { patchId: created.id, advisoryId: created.advisoryId, slaBreached: created.sla.slaBreached },
          created.regionalEntity
        );
        sendJson(res, 201, { patch: created });
        return;
      }

      const patApproveMatch = pathname.match(/^\/api\/patches\/([^/]+)\/approve$/);
      if (method === 'POST' && patApproveMatch) {
        const actor = requireActor(req, 'patches:approve');
        const patchId = decodeURIComponent(patApproveMatch[1]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => approvePatchOrMitigation(st, patchId, body, actor));
        await dispatchEvent(
          'patch.approved',
          { patchId: result.patch.id, status: result.patch.status },
          result.patch.regionalEntity
        );
        sendJson(res, 200, result);
        return;
      }

      // CIP-004 24-Hour Access Revocations
      if (method === 'GET' && pathname === '/api/revocations') {
        const actor = requireActor(req, 'revocations:read');
        const facilityId = urlObj.searchParams.get('facilityId');
        let revocations = (store.getState().revocations || [])
          .filter((r) => canAccessRegion(actor, r.regionalEntity))
          .map((r) => ({ ...r, evaluation: evaluateAccessRevocation(r) }));
        if (facilityId) revocations = revocations.filter((r) => r.facilityId === facilityId);
        sendJson(res, 200, { revocations });
        return;
      }

      if (method === 'POST' && pathname === '/api/revocations') {
        const actor = requireActor(req, 'revocations:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => createAccessRevocation(st, body, actor));
        await dispatchEvent(
          'revocation.logged',
          { revocationId: created.id, personnelName: created.personnelName },
          created.regionalEntity
        );
        sendJson(res, 201, { revocation: created });
        return;
      }

      const revAttestMatch = pathname.match(/^\/api\/revocations\/([^/]+)\/attest$/);
      if (method === 'POST' && revAttestMatch) {
        const actor = requireActor(req, 'revocations:attest');
        const revocationId = decodeURIComponent(revAttestMatch[1]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => attestAccessRevocation(st, revocationId, body, actor));
        await dispatchEvent(
          'revocation.attested',
          { revocationId: result.revocation.id, status: result.revocation.status },
          result.revocation.regionalEntity
        );
        sendJson(res, 200, result);
        return;
      }

      // CIP-010 Configuration Baselines & TCA
      if (method === 'GET' && pathname === '/api/baselines') {
        const actor = requireActor(req, 'baselines:read');
        const facilityId = urlObj.searchParams.get('facilityId');
        let baselines = (store.getState().baselines || []).filter((b) => canAccessRegion(actor, b.regionalEntity));
        if (facilityId) baselines = baselines.filter((b) => b.facilityId === facilityId);
        sendJson(res, 200, { baselines });
        return;
      }

      if (method === 'POST' && pathname === '/api/baselines') {
        const actor = requireActor(req, 'baselines:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => submitBaselineRecord(st, body, actor));
        await dispatchEvent(
          'baseline.submitted',
          { baselineId: created.id, besAssetId: created.besAssetId, passed: created.evaluation.passed },
          created.regionalEntity
        );
        sendJson(res, 201, { baseline: created });
        return;
      }

      const bslApproveMatch = pathname.match(/^\/api\/baselines\/([^/]+)\/approve$/);
      if (method === 'POST' && bslApproveMatch) {
        const actor = requireActor(req, 'baselines:approve');
        const baselineId = decodeURIComponent(bslApproveMatch[1]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => approveBaselineRecord(st, baselineId, body, actor));
        await dispatchEvent(
          'baseline.approved',
          { baselineId: result.baseline.id, besAssetId: result.baseline.besAssetId },
          result.baseline.regionalEntity
        );
        sendJson(res, 200, result);
        return;
      }

      // CIP-008 1-Hour E-ISAC / CISA Incidents
      if (method === 'GET' && pathname === '/api/incidents') {
        const actor = requireActor(req, 'incidents:read');
        const incidents = (store.getState().incidents || [])
          .filter((i) => canAccessRegion(actor, i.regionalEntity))
          .map((i) => ({ ...i, sla: evaluateCip008IncidentSla(i) }));
        sendJson(res, 200, { incidents });
        return;
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const actor = requireActor(req, 'incidents:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => createCip008Incident(st, body, actor));
        await dispatchEvent(
          'incident.opened',
          { incidentId: created.id, classification: created.classification },
          created.regionalEntity
        );
        sendJson(res, 201, { incident: created });
        return;
      }

      const incCloseMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/);
      if (method === 'POST' && incCloseMatch) {
        const actor = requireActor(req, 'incidents:close');
        const incidentId = decodeURIComponent(incCloseMatch[1]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => closeCip008Incident(st, incidentId, body, actor));
        await dispatchEvent(
          'incident.closed',
          { incidentId: result.incident.id, eisacRefNumber: result.incident.eisacRefNumber },
          result.incident.regionalEntity
        );
        sendJson(res, 200, result);
        return;
      }

      // CIP-013 Supply Chain Vendors
      if (method === 'GET' && pathname === '/api/vendors') {
        const actor = requireActor(req, 'vendors:read');
        const vendors = (store.getState().vendors || []).filter((v) => canAccessRegion(actor, v.regionalEntity));
        sendJson(res, 200, { vendors });
        return;
      }

      if (method === 'POST' && pathname === '/api/vendors') {
        const actor = requireActor(req, 'vendors:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => createSupplyChainVendor(st, body, actor));
        await dispatchEvent(
          'vendor.submitted',
          { vendorId: created.id, vendorName: created.vendorName, score: created.evaluation.score },
          created.regionalEntity
        );
        sendJson(res, 201, { vendor: created });
        return;
      }

      const vndApproveMatch = pathname.match(/^\/api\/vendors\/([^/]+)\/approve$/);
      if (method === 'POST' && vndApproveMatch) {
        const actor = requireActor(req, 'vendors:approve');
        const vendorId = decodeURIComponent(vndApproveMatch[1]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => approveSupplyChainVendor(st, vendorId, body, actor));
        await dispatchEvent(
          'vendor.approved',
          { vendorId: result.vendor.id, vendorName: result.vendor.vendorName },
          result.vendor.regionalEntity
        );
        sendJson(res, 200, result);
        return;
      }

      // Technical Feasibility Exceptions (TFE Waivers)
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireActor(req, 'waivers:read');
        const waivers = (store.getState().waivers || []).filter((w) => canAccessRegion(actor, w.regionalEntity));
        sendJson(res, 200, { waivers });
        return;
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireActor(req, 'waivers:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => createTfeWaiver(st, body, actor));
        await dispatchEvent(
          'waiver.created',
          { waiverId: created.id, exceptionCode: created.exceptionCode },
          created.regionalEntity
        );
        sendJson(res, 201, { waiver: created });
        return;
      }

      const wavApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && wavApproveMatch) {
        const actor = requireActor(req, 'waivers:approve');
        const waiverId = decodeURIComponent(wavApproveMatch[1]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => approveTfeWaiver(st, waiverId, body, actor));
        await dispatchEvent(
          'waiver.approved',
          { waiverId: result.waiver.id, exceptionCode: result.waiver.exceptionCode },
          result.waiver.regionalEntity
        );
        sendJson(res, 200, result);
        return;
      }

      // Governance Freeze, Posture Radar, JWKS Rotation
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireActor(req, 'governance:freeze');
        const body = await readJsonBody(req);
        const gov = store.mutate((st) => setGovernanceFreeze(st, body, actor));
        await dispatchEvent(
          'governance.freeze_changed',
          { regionalEntity: body.regionalEntity || 'GLOBAL', active: Boolean(body.active) },
          body.regionalEntity || 'ALL'
        );
        sendJson(res, 200, { governance: gov });
        return;
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireActor(req, 'radar:run');
        const body = await readJsonBody(req);
        const snapshot = store.mutate((st) =>
          runPostureRadar(
            st,
            { forceBypassCooldown: Boolean(body.forceBypassCooldown && actor.role === 'ADMIN') },
            actor
          )
        );
        await dispatchEvent(
          'radar.completed',
          { radarId: snapshot.id, passCount: snapshot.passCount, openViolations: snapshot.openViolations },
          actor.regionScope || 'ALL'
        );
        sendJson(res, 200, snapshot);
        return;
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireActor(req, 'keys:rotate');
        const nextKey = store.mutate((st) => {
          const rotated = rotateSigningKey(st, actor);
          appendAudit(st, {
            action: 'JWKS_KEY_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'jwks',
            resourceId: rotated.kid,
            summary: `Rotated Ed25519 signing key to ${rotated.kid} (previous key retained for zero-downtime verification)`,
          });
          return rotated;
        });
        sendJson(res, 200, { activeKid: nextKey.kid, jwks: getJwksDocument(store.getState()) });
        return;
      }

      // 6-Year AES-256-GCM BCSI / RSAW Evidence Vault (CIP-011)
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireActor(req, 'vault:read');
        const state = store.getState();
        const records = ((state.vault && state.vault.records) || [])
          .filter((r) => canAccessRegion(actor, r.regionalEntity))
          .map(sanitizeVaultMeta);
        sendJson(res, 200, { activeKekId: state.vault ? state.vault.activeKekId : null, records });
        return;
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireActor(req, 'vault:write');
        const body = await readJsonBody(req);
        const region = String(body.regionalEntity || 'WECC').toUpperCase();
        enforceRegionScope(actor, region);
        const meta = store.mutate((st) => {
          const saved = storeVaultDocument(st, { ...body, regionalEntity: region }, actor);
          appendAudit(st, {
            action: 'BCSI_VAULT_STORED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: saved.regionalEntity,
            resourceType: 'vault',
            resourceId: saved.id,
            summary: `Encrypted BCSI RSAW evidence "${saved.title}" (${saved.retentionMonths}m retention)`,
          });
          return saved;
        });
        sendJson(res, 201, { record: meta });
        return;
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireActor(req, 'vault:rotate');
        const result = store.mutate((st) => {
          const rot = rotateVaultKek(st, actor);
          appendAudit(st, {
            action: 'BCSI_VAULT_KEK_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'vault',
            resourceId: rot.newKekId,
            summary: `Rotated BCSI Vault KEK from ${rot.oldKekId} to ${rot.newKekId} (${rot.rewrapped} DEKs rewrapped)`,
          });
          return rot;
        });
        sendJson(res, 200, result);
        return;
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'GET' && vaultDecryptMatch) {
        const actor = requireActor(req, 'vault:decrypt');
        const recordId = decodeURIComponent(vaultDecryptMatch[1]);
        const state = store.getState();
        const rec = ((state.vault && state.vault.records) || []).find((r) => r.id === recordId);
        if (rec) enforceRegionScope(actor, rec.regionalEntity);
        const plain = decryptVaultDocument(state, recordId);
        sendJson(res, 200, { record: plain });
        return;
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireActor(req, 'vault:hold');
        const recordId = decodeURIComponent(vaultHoldMatch[1]);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => {
          const resMeta = setVaultLegalHold(st, recordId, Boolean(body.legalHold), body.reason);
          appendAudit(st, {
            action: resMeta.legalHold ? 'BCSI_LEGAL_HOLD_SET' : 'BCSI_LEGAL_HOLD_RELEASED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: resMeta.regionalEntity,
            resourceType: 'vault',
            resourceId: resMeta.id,
            summary: `${resMeta.legalHold ? 'Placed' : 'Released'} FERC Legal Hold on ${resMeta.id}`,
          });
          return resMeta;
        });
        sendJson(res, 200, { record: updated });
        return;
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireActor(req, 'vault:shred');
        const recordId = decodeURIComponent(vaultShredMatch[1]);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => {
          const resMeta = shredVaultDocument(st, recordId, {
            overrideExpiredCheck: Boolean(body.overrideExpiredCheck && actor.role === 'ADMIN'),
          });
          appendAudit(st, {
            action: 'BCSI_DOCUMENT_SHREDDED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: resMeta.regionalEntity,
            resourceType: 'vault',
            resourceId: resMeta.id,
            summary: `Cryptographically shredded BCSI vault document ${resMeta.id}`,
          });
          return resMeta;
        });
        sendJson(res, 200, { record: updated });
        return;
      }

      // Portal Admin Invites
      if (method === 'GET' && pathname === '/api/portal-invites') {
        const actor = requireActor(req, 'portal:admin');
        const invites = (store.getState().portalInvites || [])
          .filter((i) => canAccessRegion(actor, i.regionalEntity))
          .map((i) => ({
            id: i.id,
            facilityId: i.facilityId,
            regionalEntity: i.regionalEntity,
            recipientName: i.recipientName,
            portalRole: i.portalRole,
            status: i.status,
            expiresAt: i.expiresAt,
            createdAt: i.createdAt,
          }));
        sendJson(res, 200, { invites });
        return;
      }

      if (method === 'POST' && pathname === '/api/portal-invites') {
        const actor = requireActor(req, 'portal:admin');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => createPortalInvite(st, body, actor));
        sendJson(res, 201, { invite: created });
        return;
      }

      const invRevokeMatch = pathname.match(/^\/api\/portal-invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && invRevokeMatch) {
        const actor = requireActor(req, 'portal:admin');
        const invId = decodeURIComponent(invRevokeMatch[1]);
        const updated = store.mutate((st) => revokePortalInvite(st, invId, actor));
        sendJson(res, 200, { invite: updated });
        return;
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireActor(req, 'webhooks:read');
        const state = store.getState();
        const webhooks = (state.webhooks || []).map((w) => ({
          id: w.id,
          name: w.name,
          url: w.url,
          events: w.events,
          active: w.active,
          hasPreviousSecret: Boolean(w.previousSecret),
          createdAt: w.createdAt,
        }));
        sendJson(res, 200, { webhooks, deliveries: (state.webhookDeliveries || []).slice(0, 50) });
        return;
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireActor(req, 'webhooks:write');
        const body = await readJsonBody(req);
        const hook = store.mutate((st) => {
          const created = createWebhook(st, body, { allowLoopback: allowLoopbackWebhooks });
          appendAudit(st, {
            action: 'WEBHOOK_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook',
            resourceId: created.id,
            summary: `Registered webhook ${created.name} -> ${created.url}`,
          });
          return created;
        });
        sendJson(res, 201, { webhook: hook });
        return;
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireActor(req, 'webhooks:write');
        const whId = decodeURIComponent(whRotateMatch[1]);
        const hook = store.mutate((st) => {
          const rotated = rotateWebhookSecret(st, whId);
          appendAudit(st, {
            action: 'WEBHOOK_SECRET_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook',
            resourceId: rotated.id,
            summary: `Rotated HMAC secret for webhook ${rotated.id}`,
          });
          return rotated;
        });
        sendJson(res, 200, { webhook: hook });
        return;
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requireActor(req, 'webhooks:write');
        const deliveryId = decodeURIComponent(whReplayMatch[1]);
        const delivery = await replayDelivery(store.getState(), deliveryId, { allowLoopback: allowLoopbackWebhooks });
        store.save();
        sendJson(res, 200, { delivery });
        return;
      }

      // CSV Exports (UTF-8 BOM + Formula-Injection Safe)
      if (method === 'GET' && pathname === '/api/exports/facilities.csv') {
        const actor = requireActor(req, 'exports:read');
        const state = store.getState();
        const facilities = (state.facilities || []).filter((f) => canAccessRegion(actor, f.regionalEntity));
        sendText(res, 200, exportFacilitiesCsv(state, facilities), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="nercforge-bes-facilities.csv"',
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/patches.csv') {
        const actor = requireActor(req, 'exports:read');
        const patches = (store.getState().patches || []).filter((p) => canAccessRegion(actor, p.regionalEntity));
        sendText(res, 200, exportPatchesCsv(patches), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="nercforge-cip007-patches.csv"',
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/revocations.csv') {
        const actor = requireActor(req, 'exports:read');
        const revocations = (store.getState().revocations || []).filter((r) => canAccessRegion(actor, r.regionalEntity));
        sendText(res, 200, exportRevocationsCsv(revocations), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="nercforge-cip004-revocations.csv"',
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/baselines.csv') {
        const actor = requireActor(req, 'exports:read');
        const baselines = (store.getState().baselines || []).filter((b) => canAccessRegion(actor, b.regionalEntity));
        sendText(res, 200, exportBaselinesCsv(baselines), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="nercforge-cip010-baselines.csv"',
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
        const actor = requireActor(req, 'exports:read');
        const incidents = (store.getState().incidents || []).filter((i) => canAccessRegion(actor, i.regionalEntity));
        sendText(res, 200, exportIncidentsCsv(incidents), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="nercforge-cip008-incidents.csv"',
        });
        return;
      }

      // Audit Trail & Integrity Check
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireActor(req, 'audit:read');
        const state = store.getState();
        const entries = (state.auditLog || [])
          .filter((a) => canAccessRegion(actor, a.regionScope))
          .slice(-100)
          .reverse();
        sendJson(res, 200, { integrity: verifyAuditChain(state.auditLog || []), entries });
        return;
      }

      sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      sendJson(res, status, {
        error: err.message || 'Internal server error',
        code: err.code || 'INTERNAL_ERROR',
      });
    }
  });

  return {
    server,
    store,
    sseHub,
    listen(port = 0, host = '127.0.0.1') {
      return new Promise((resolve) => {
        server.listen(port, host, () => {
          const addr = server.address();
          resolve({ port: addr.port, host: addr.address, url: `http://${addr.address}:${addr.port}` });
        });
      });
    },
    close() {
      sseHub.closeAll();
      return new Promise((resolve) => {
        server.close(() => resolve());
        if (typeof server.closeAllConnections === 'function') {
          server.closeAllConnections();
        }
      });
    },
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3110);
  const host = process.env.HOST || '127.0.0.1';
  const instance = createServer({
    dataFile: process.env.NERCFORGE_DATA_FILE,
    allowLoopbackWebhooks: process.env.NERCFORGE_ALLOW_LOOPBACK_WEBHOOKS === '1',
  });
  instance.listen(port, host).then(({ url }) => {
    console.log(`NERCForge (NERC CIP v5/v7/v8 BES Cyber Asset Studio) listening on ${url}`);
  });
}

module.exports = { createServer };
