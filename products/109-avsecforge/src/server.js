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
  verifySecretPin,
  signPortalToken,
  verifyPortalToken,
  appendAudit,
  verifyAuditChain,
  authenticateActor,
  hasPermission,
  canAccessAuthority,
} = require('./security');
const {
  validateIcao24,
  validateFlsPartNumber,
  validateOrgApproval,
  computeCrc32Hex,
  evaluateSraThreat,
  evaluateFlsRelease,
  evaluateEccairsSla,
  computeFleetAogExposure,
  AVIATION_THREAT_CATALOG,
} = require('./avsec-engine');
const {
  assertNoCrewPassengerPii,
  getProgramOrThrow,
  createProgram,
  updateControl,
  certifyProgramIsms,
  createSraThreat,
  approveSraThreat,
  createFlsPackage,
  approveFlsPackage,
  createSupplierAttestation,
  approveSupplierAttestation,
  createOccurrence,
  closeOccurrence,
  createPentest,
  certifyPentest,
  createWaiver,
  approveWaiver,
  setGovernanceFreeze,
  evaluateProgramGate,
  runPostureRadar,
  createPortalInvite,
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
  exportProgramsCsv,
  exportSraRegisterCsv,
  exportFlsLoadsCsv,
  exportOccurrencesCsv,
  buildCertificationBundle,
  renderAirworthinessDossierHtml,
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
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'avsecforge-state.json');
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

  function assertProgramAuthorityScope(actor, program) {
    if (!canAccessAuthority(actor, program.authority)) {
      const err = new Error(`Actor authorityScope "${actor.authorityScope}" cannot access "${program.authority}"`);
      err.status = 403;
      err.code = 'AUTHORITY_SCOPE_DENIED';
      throw err;
    }
  }

  async function dispatchEvent(eventName, payload, authorityScope = 'ALL') {
    sseHub.broadcast(eventName, payload, authorityScope);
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

      // Public endpoints
      if (method === 'GET' && pathname === '/health') {
        const state = store.getState();
        const audit = verifyAuditChain(state.auditLog || []);
        sendJson(res, 200, {
          status: 'ok',
          product: 'AvSecForge',
          version: state.version || '1.0.0',
          standards: ['EASA Part-IS (EU 2022/1645 & 2023/203)', 'DO-326A/ED-202A', 'DO-356A', 'DO-178C', 'DO-355/ARINC 665'],
          programs: (state.programs || []).length,
          auditChainValid: audit.valid,
          ts: new Date().toISOString(),
        });
        return;
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        sendJson(res, 200, getJwksDocument(store.getState()));
        return;
      }

      // Public posture widget endpoint (zero-leakage summary only)
      const pubPostureMatch = pathname.match(/^\/api\/public\/posture\/([^/]+)$/);
      if (method === 'GET' && pubPostureMatch) {
        const programId = decodeURIComponent(pubPostureMatch[1]);
        const state = store.getState();
        const gate = evaluateProgramGate(state, programId);
        const prog = getProgramOrThrow(state, programId);
        sendJson(res, 200, {
          programId: prog.id,
          programName: prog.name,
          authority: prog.authority,
          orgApprovalNumber: prog.orgApprovalNumber,
          activeFlsPartNumber: prog.activeFlsPartNumber,
          ismsCertified: prog.ismsCertified,
          decision: gate.decision,
          readinessScore: gate.readinessScore,
          openBlockersCount: gate.blockers.length,
          evaluatedAt: gate.evaluatedAt,
        });
        return;
      }

      // Zero-Leakage DER / Avionics Supplier Portal endpoints
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const state = store.getState();
        const invite = (state.portalInvites || []).find((i) => i.id === body.inviteId);
        if (!invite || invite.status !== 'ACTIVE') {
          sendJson(res, 401, { error: 'Invalid or revoked portal invite', code: 'PORTAL_AUTH_FAILED' });
          return;
        }
        if (invite.expiresAt && new Date(invite.expiresAt).getTime() < Date.now()) {
          sendJson(res, 401, { error: 'Portal invite expired', code: 'PORTAL_INVITE_EXPIRED' });
          return;
        }
        if (!verifySecretPin(body.pin, invite.pinHash)) {
          sendJson(res, 401, { error: 'Invalid DER/Supplier portal PIN', code: 'PORTAL_AUTH_FAILED' });
          return;
        }
        const signed = signPortalToken(state, {
          inviteId: invite.id,
          programId: invite.programId,
          authority: invite.authority,
          recipientName: invite.recipientName,
          recipientRole: invite.recipientRole,
        });
        store.mutate((st) => {
          appendAudit(st, {
            action: 'PORTAL_AUTH_SUCCESS',
            actorId: invite.id,
            actorRole: invite.recipientRole,
            authorityScope: invite.authority,
            resourceType: 'portal',
            resourceId: invite.programId,
            summary: `Authenticated DER/Supplier portal session for ${invite.recipientName}`,
          });
        });
        sendJson(res, 200, {
          token: signed.token,
          programId: invite.programId,
          recipientName: invite.recipientName,
          recipientRole: invite.recipientRole,
          expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
        });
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
          sendJson(res, 401, { error: `Portal session rejected: ${verified.reason}`, code: 'PORTAL_UNAUTHORIZED' });
          return;
        }
        const { payload, invite } = verified;

        if (method === 'GET' && pathname === '/api/portal/dossier') {
          const prog = getProgramOrThrow(state, invite.programId);
          const gate = evaluateProgramGate(state, prog.id);
          const sras = (state.sraThreats || [])
            .filter((s) => s.programId === prog.id)
            .map((s) => ({
              id: s.id,
              assetName: s.assetName,
              safetyEffect: s.safetyEffect,
              requiredDal: s.requiredDal,
              salLevel: s.salLevel,
              residualRisk: s.residualRisk,
              status: s.status,
              approvalCertToken: s.approvalCertToken,
            }));
          const fls = (state.flsPackages || [])
            .filter((f) => f.programId === prog.id)
            .map((f) => ({
              id: f.id,
              flsPartNumber: f.flsPartNumber,
              lruTarget: f.lruTarget,
              dalLevel: f.dalLevel,
              securityVersion: f.securityVersion,
              luhCrc32: f.luhCrc32,
              status: f.status,
              releaseCertToken: f.releaseCertToken,
            }));
          const suppliers = (state.suppliers || [])
            .filter((s) => s.programId === prog.id)
            .map((s) => ({
              id: s.id,
              supplierName: s.supplierName,
              lruComponent: s.lruComponent,
              partIsFlowdownSigned: s.partIsFlowdownSigned,
              sbomDelivered: s.sbomDelivered,
              status: s.status,
              attestationCertToken: s.attestationCertToken,
            }));
          // Strictly zero-leakage: no apiKeys, no vault ciphertexts, no other programs, no internal secrets
          sendJson(res, 200, {
            recipientName: invite.recipientName,
            recipientRole: invite.recipientRole,
            program: {
              id: prog.id,
              name: prog.name,
              organizationName: prog.organizationName,
              authority: prog.authority,
              orgApprovalNumber: prog.orgApprovalNumber,
              referenceIcao24: prog.referenceIcao24,
              activeFlsPartNumber: prog.activeFlsPartNumber,
              ismsCertified: prog.ismsCertified,
              ismsCertToken: prog.ismsCertToken,
            },
            gate,
            sraSummaries: sras,
            flsSummaries: fls,
            supplierSummaries: suppliers,
            jwks: getJwksDocument(state),
          });
          return;
        }

        if (method === 'POST' && pathname === '/api/portal/supplier-submission') {
          const body = await readJsonBody(req);
          assertNoCrewPassengerPii(body);
          const created = store.mutate((st) =>
            createSupplierAttestation(
              st,
              {
                programId: invite.programId,
                supplierName: body.supplierName || invite.recipientName,
                supplierType: body.supplierType || 'TIER1_AVIONICS_OEM',
                lruComponent: body.lruComponent || 'Avionics LRU Module',
                partIsFlowdownSigned: Boolean(body.partIsFlowdownSigned),
                sbomDelivered: Boolean(body.sbomDelivered),
                do326aEvidenceAttached: Boolean(body.do326aEvidenceAttached),
              },
              { id: invite.id, role: invite.recipientRole }
            )
          );
          await dispatchEvent('supplier.portal_submitted', { supplierId: created.id, programId: invite.programId }, invite.authority);
          sendJson(res, 201, { supplier: created });
          return;
        }

        if (method === 'POST' && pathname === '/api/portal/logout') {
          store.mutate((st) => {
            if (!Array.isArray(st.revokedJtis)) st.revokedJtis = [];
            if (payload.jti && !st.revokedJtis.includes(payload.jti)) {
              st.revokedJtis.push(payload.jti);
            }
            appendAudit(st, {
              action: 'PORTAL_LOGOUT',
              actorId: invite.id,
              actorRole: invite.recipientRole,
              authorityScope: invite.authority,
              resourceType: 'portal',
              resourceId: payload.jti,
              summary: 'Revoked DER/Supplier portal session JTI',
            });
          });
          sendJson(res, 200, { revoked: true, jti: payload.jti });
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

      // Utility validators & catalogs
      if (method === 'GET' && pathname === '/api/catalog/threats') {
        requireActor(req, 'sra:read');
        sendJson(res, 200, { catalog: AVIATION_THREAT_CATALOG });
        return;
      }

      if (method === 'POST' && pathname === '/api/tools/validate-ids') {
        requireActor(req, 'overview:read');
        const body = await readJsonBody(req);
        sendJson(res, 200, {
          icao24: body.icao24 !== undefined ? validateIcao24(body.icao24) : null,
          flsPartNumber: body.flsPartNumber !== undefined ? validateFlsPartNumber(body.flsPartNumber) : null,
          orgApproval: body.orgApproval !== undefined ? validateOrgApproval(body.orgApproval) : null,
          crc32: body.luhPayload !== undefined ? computeCrc32Hex(body.luhPayload) : null,
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/tools/score-sra') {
        requireActor(req, 'sra:read');
        const body = await readJsonBody(req);
        sendJson(res, 200, evaluateSraThreat(body));
        return;
      }

      if (method === 'POST' && pathname === '/api/tools/check-fls') {
        requireActor(req, 'fls:read');
        const body = await readJsonBody(req);
        sendJson(res, 200, evaluateFlsRelease(body));
        return;
      }

      // Executive Overview
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireActor(req, 'overview:read');
        const state = store.getState();
        const programs = (state.programs || []).filter((p) => canAccessAuthority(actor, p.authority));
        const programIds = new Set(programs.map((p) => p.id));
        const gates = programs.map((p) => evaluateProgramGate(state, p.id));
        const sraThreats = (state.sraThreats || []).filter((s) => programIds.has(s.programId));
        const flsPackages = (state.flsPackages || []).filter((f) => programIds.has(f.programId));
        const occurrences = (state.occurrences || []).filter((o) => programIds.has(o.programId));
        const openOccurrences = occurrences.filter((o) => o.status !== 'CLOSED');
        const fleetAogExposure = computeFleetAogExposure(programs, openOccurrences);
        const auditIntegrity = verifyAuditChain(state.auditLog || []);

        sendJson(res, 200, {
          actor: { id: actor.id, name: actor.name, role: actor.role, authorityScope: actor.authorityScope },
          governance: state.governance,
          kpis: {
            programsTotal: programs.length,
            programsPassing: gates.filter((g) => g.decision === 'PASS').length,
            programsBlocked: gates.filter((g) => g.decision === 'BLOCKED').length,
            programsFrozen: gates.filter((g) => g.decision === 'FROZEN').length,
            openSal3Threats: sraThreats.filter((s) => s.salLevel === 'SAL_3' && s.status !== 'APPROVED').length,
            releasedFlsLoads: flsPackages.filter((f) => f.status === 'RELEASED').length,
            openOccurrences: openOccurrences.length,
            overdue72hOccurrences: openOccurrences.filter((o) => evaluateEccairsSla(o).slaBreached).length,
            vaultRecords: ((state.vault && state.vault.records) || []).filter((r) => !r.shredded).length,
          },
          fleetAogExposure,
          gates,
          lastRadarRunAt: state.lastRadarRunAt,
          auditIntegrity,
        });
        return;
      }

      // Aircraft Programs
      if (method === 'GET' && pathname === '/api/programs') {
        const actor = requireActor(req, 'programs:read');
        const state = store.getState();
        const programs = (state.programs || [])
          .filter((p) => canAccessAuthority(actor, p.authority))
          .map((p) => ({ ...p, gate: evaluateProgramGate(state, p.id) }));
        sendJson(res, 200, { programs });
        return;
      }

      if (method === 'POST' && pathname === '/api/programs') {
        const actor = requireActor(req, 'programs:write');
        const body = await readJsonBody(req);
        const targetAuth = String(body.authority || 'EASA_EU').toUpperCase();
        if (!canAccessAuthority(actor, targetAuth)) {
          sendJson(res, 403, { error: `Cannot create program outside scope ${actor.authorityScope}`, code: 'AUTHORITY_SCOPE_DENIED' });
          return;
        }
        const created = store.mutate((st) => createProgram(st, body, actor));
        await dispatchEvent('program.created', { programId: created.program.id, name: created.program.name }, created.program.authority);
        sendJson(res, 201, created);
        return;
      }

      const gateMatch = pathname.match(/^\/api\/programs\/([^/]+)\/gate$/);
      if (method === 'GET' && gateMatch) {
        const actor = requireActor(req, 'programs:read');
        const programId = decodeURIComponent(gateMatch[1]);
        const state = store.getState();
        const prog = getProgramOrThrow(state, programId);
        assertProgramAuthorityScope(actor, prog);
        sendJson(res, 200, evaluateProgramGate(state, programId));
        return;
      }

      const certMatch = pathname.match(/^\/api\/programs\/([^/]+)\/certify-isms$/);
      if (method === 'POST' && certMatch) {
        const actor = requireActor(req, 'isms:certify');
        const programId = decodeURIComponent(certMatch[1]);
        const state = store.getState();
        const prog = getProgramOrThrow(state, programId);
        assertProgramAuthorityScope(actor, prog);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => certifyProgramIsms(st, programId, body, actor));
        await dispatchEvent('program.isms_certified', { programId, orgApprovalNumber: prog.orgApprovalNumber }, prog.authority);
        sendJson(res, 200, result);
        return;
      }

      const bundleMatch = pathname.match(/^\/api\/programs\/([^/]+)\/certification-bundle$/);
      if (method === 'GET' && bundleMatch) {
        const actor = requireActor(req, 'exports:read');
        const programId = decodeURIComponent(bundleMatch[1]);
        const state = store.getState();
        const prog = getProgramOrThrow(state, programId);
        assertProgramAuthorityScope(actor, prog);
        sendJson(res, 200, buildCertificationBundle(state, programId));
        return;
      }

      const dossierMatch = pathname.match(/^\/api\/programs\/([^/]+)\/dossier\.html$/);
      if (method === 'GET' && dossierMatch) {
        const actor = requireActor(req, 'exports:read');
        const programId = decodeURIComponent(dossierMatch[1]);
        const state = store.getState();
        const prog = getProgramOrThrow(state, programId);
        assertProgramAuthorityScope(actor, prog);
        sendText(res, 200, renderAirworthinessDossierHtml(state, programId), 'text/html; charset=utf-8');
        return;
      }

      // Controls
      if (method === 'GET' && pathname === '/api/controls') {
        const actor = requireActor(req, 'controls:read');
        const state = store.getState();
        const programId = urlObj.searchParams.get('programId');
        let controls = (state.controls || []).filter((c) => canAccessAuthority(actor, c.authority));
        if (programId) controls = controls.filter((c) => c.programId === programId);
        sendJson(res, 200, { controls });
        return;
      }

      const ctrlPatchMatch = pathname.match(/^\/api\/controls\/([^/]+)$/);
      if ((method === 'PATCH' || method === 'PUT') && ctrlPatchMatch) {
        const actor = requireActor(req, 'controls:write');
        const controlId = decodeURIComponent(ctrlPatchMatch[1]);
        const existing = (store.getState().controls || []).find((c) => c.id === controlId);
        if (existing && !canAccessAuthority(actor, existing.authority)) {
          sendJson(res, 403, { error: 'Authority scope denied', code: 'AUTHORITY_SCOPE_DENIED' });
          return;
        }
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => updateControl(st, controlId, body, actor));
        await dispatchEvent('control.updated', { controlId: updated.id, code: updated.code, status: updated.status }, updated.authority);
        sendJson(res, 200, { control: updated });
        return;
      }

      // DO-326A SRA Threats
      if (method === 'GET' && pathname === '/api/sra') {
        const actor = requireActor(req, 'sra:read');
        const state = store.getState();
        const programId = urlObj.searchParams.get('programId');
        let threats = (state.sraThreats || []).filter((s) => canAccessAuthority(actor, s.authority));
        if (programId) threats = threats.filter((s) => s.programId === programId);
        sendJson(res, 200, { sraThreats: threats });
        return;
      }

      if (method === 'POST' && pathname === '/api/sra') {
        const actor = requireActor(req, 'sra:write');
        const body = await readJsonBody(req);
        const prog = getProgramOrThrow(store.getState(), body.programId);
        assertProgramAuthorityScope(actor, prog);
        const created = store.mutate((st) => createSraThreat(st, body, actor));
        await dispatchEvent('sra.created', { sraId: created.id, salLevel: created.salLevel, riskLevel: created.riskLevel }, prog.authority);
        sendJson(res, 201, { sra: created });
        return;
      }

      const sraApproveMatch = pathname.match(/^\/api\/sra\/([^/]+)\/approve$/);
      if (method === 'POST' && sraApproveMatch) {
        const actor = requireActor(req, 'sra:approve');
        const sraId = decodeURIComponent(sraApproveMatch[1]);
        const existing = (store.getState().sraThreats || []).find((s) => s.id === sraId);
        if (existing && !canAccessAuthority(actor, existing.authority)) {
          sendJson(res, 403, { error: 'Authority scope denied', code: 'AUTHORITY_SCOPE_DENIED' });
          return;
        }
        const body = await readJsonBody(req);
        const result = store.mutate((st) => approveSraThreat(st, sraId, body, actor));
        await dispatchEvent('sra.approved', { sraId: result.sra.id, salLevel: result.sra.salLevel }, result.sra.authority);
        sendJson(res, 200, result);
        return;
      }

      // DO-355 / ARINC 665 FLS Packages
      if (method === 'GET' && pathname === '/api/fls') {
        const actor = requireActor(req, 'fls:read');
        const state = store.getState();
        const programId = urlObj.searchParams.get('programId');
        let loads = (state.flsPackages || []).filter((f) => canAccessAuthority(actor, f.authority));
        if (programId) loads = loads.filter((f) => f.programId === programId);
        sendJson(res, 200, { flsPackages: loads });
        return;
      }

      if (method === 'POST' && pathname === '/api/fls') {
        const actor = requireActor(req, 'fls:write');
        const body = await readJsonBody(req);
        const prog = getProgramOrThrow(store.getState(), body.programId);
        assertProgramAuthorityScope(actor, prog);
        const created = store.mutate((st) => createFlsPackage(st, body, actor));
        await dispatchEvent('fls.submitted', { flsId: created.id, flsPartNumber: created.flsPartNumber, passed: created.evaluation.passed }, prog.authority);
        sendJson(res, 201, { flsPackage: created });
        return;
      }

      const flsApproveMatch = pathname.match(/^\/api\/fls\/([^/]+)\/approve$/);
      if (method === 'POST' && flsApproveMatch) {
        const actor = requireActor(req, 'fls:approve');
        const flsId = decodeURIComponent(flsApproveMatch[1]);
        const existing = (store.getState().flsPackages || []).find((f) => f.id === flsId);
        if (existing && !canAccessAuthority(actor, existing.authority)) {
          sendJson(res, 403, { error: 'Authority scope denied', code: 'AUTHORITY_SCOPE_DENIED' });
          return;
        }
        const body = await readJsonBody(req);
        const result = store.mutate((st) => approveFlsPackage(st, flsId, body, actor));
        await dispatchEvent('fls.released', { flsId: result.flsPackage.id, flsPartNumber: result.flsPackage.flsPartNumber }, result.flsPackage.authority);
        sendJson(res, 200, result);
        return;
      }

      // Suppliers (IS.D.OR.235)
      if (method === 'GET' && pathname === '/api/suppliers') {
        const actor = requireActor(req, 'suppliers:read');
        const suppliers = (store.getState().suppliers || []).filter((s) => canAccessAuthority(actor, s.authority));
        sendJson(res, 200, { suppliers });
        return;
      }

      if (method === 'POST' && pathname === '/api/suppliers') {
        const actor = requireActor(req, 'suppliers:write');
        const body = await readJsonBody(req);
        const prog = getProgramOrThrow(store.getState(), body.programId);
        assertProgramAuthorityScope(actor, prog);
        const created = store.mutate((st) => createSupplierAttestation(st, body, actor));
        await dispatchEvent('supplier.created', { supplierId: created.id, supplierName: created.supplierName }, prog.authority);
        sendJson(res, 201, { supplier: created });
        return;
      }

      const supApproveMatch = pathname.match(/^\/api\/suppliers\/([^/]+)\/approve$/);
      if (method === 'POST' && supApproveMatch) {
        const actor = requireActor(req, 'suppliers:approve');
        const supId = decodeURIComponent(supApproveMatch[1]);
        const existing = (store.getState().suppliers || []).find((s) => s.id === supId);
        if (existing && !canAccessAuthority(actor, existing.authority)) {
          sendJson(res, 403, { error: 'Authority scope denied', code: 'AUTHORITY_SCOPE_DENIED' });
          return;
        }
        const body = await readJsonBody(req);
        const result = store.mutate((st) => approveSupplierAttestation(st, supId, body, actor));
        await dispatchEvent('supplier.attested', { supplierId: result.supplier.id }, result.supplier.authority);
        sendJson(res, 200, result);
        return;
      }

      // Occurrences (IS.D.OR.230 72h ECCAIRS2)
      if (method === 'GET' && pathname === '/api/occurrences') {
        const actor = requireActor(req, 'occurrences:read');
        const occurrences = (store.getState().occurrences || [])
          .filter((o) => canAccessAuthority(actor, o.authority))
          .map((o) => ({ ...o, sla: evaluateEccairsSla(o) }));
        sendJson(res, 200, { occurrences });
        return;
      }

      if (method === 'POST' && pathname === '/api/occurrences') {
        const actor = requireActor(req, 'occurrences:write');
        const body = await readJsonBody(req);
        const prog = getProgramOrThrow(store.getState(), body.programId);
        assertProgramAuthorityScope(actor, prog);
        const created = store.mutate((st) => createOccurrence(st, body, actor));
        await dispatchEvent('occurrence.created', { occurrenceId: created.id, safetyEffect: created.safetyEffect }, prog.authority);
        sendJson(res, 201, { occurrence: created });
        return;
      }

      const occCloseMatch = pathname.match(/^\/api\/occurrences\/([^/]+)\/close$/);
      if (method === 'POST' && occCloseMatch) {
        const actor = requireActor(req, 'occurrences:close');
        const occId = decodeURIComponent(occCloseMatch[1]);
        const existing = (store.getState().occurrences || []).find((o) => o.id === occId);
        if (existing && !canAccessAuthority(actor, existing.authority)) {
          sendJson(res, 403, { error: 'Authority scope denied', code: 'AUTHORITY_SCOPE_DENIED' });
          return;
        }
        const body = await readJsonBody(req);
        const result = store.mutate((st) => closeOccurrence(st, occId, body, actor));
        await dispatchEvent('occurrence.closed', { occurrenceId: result.occurrence.id, eccairsRefNumber: result.occurrence.eccairsRefNumber }, result.occurrence.authority);
        sendJson(res, 200, result);
        return;
      }

      // Avionics Bench Pentests
      if (method === 'GET' && pathname === '/api/pentests') {
        const actor = requireActor(req, 'pentests:read');
        const pentests = (store.getState().pentests || []).filter((p) => canAccessAuthority(actor, p.authority));
        sendJson(res, 200, { pentests });
        return;
      }

      if (method === 'POST' && pathname === '/api/pentests') {
        const actor = requireActor(req, 'pentests:write');
        const body = await readJsonBody(req);
        const prog = getProgramOrThrow(store.getState(), body.programId);
        assertProgramAuthorityScope(actor, prog);
        const created = store.mutate((st) => createPentest(st, body, actor));
        await dispatchEvent('pentest.submitted', { pentestId: created.id }, prog.authority);
        sendJson(res, 201, { pentest: created });
        return;
      }

      const ptCertMatch = pathname.match(/^\/api\/pentests\/([^/]+)\/certify$/);
      if (method === 'POST' && ptCertMatch) {
        const actor = requireActor(req, 'pentests:certify');
        const ptId = decodeURIComponent(ptCertMatch[1]);
        const existing = (store.getState().pentests || []).find((p) => p.id === ptId);
        if (existing && !canAccessAuthority(actor, existing.authority)) {
          sendJson(res, 403, { error: 'Authority scope denied', code: 'AUTHORITY_SCOPE_DENIED' });
          return;
        }
        const body = await readJsonBody(req);
        const result = store.mutate((st) => certifyPentest(st, ptId, body, actor));
        await dispatchEvent('pentest.certified', { pentestId: result.pentest.id }, result.pentest.authority);
        sendJson(res, 200, result);
        return;
      }

      // Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireActor(req, 'waivers:read');
        const waivers = (store.getState().waivers || []).filter((w) => canAccessAuthority(actor, w.authority));
        sendJson(res, 200, { waivers });
        return;
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireActor(req, 'waivers:write');
        const body = await readJsonBody(req);
        const prog = getProgramOrThrow(store.getState(), body.programId);
        assertProgramAuthorityScope(actor, prog);
        const created = store.mutate((st) => createWaiver(st, body, actor));
        await dispatchEvent('waiver.requested', { waiverId: created.id, requirementCode: created.requirementCode }, prog.authority);
        sendJson(res, 201, { waiver: created });
        return;
      }

      const wavApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && wavApproveMatch) {
        const actor = requireActor(req, 'waivers:approve');
        const wavId = decodeURIComponent(wavApproveMatch[1]);
        const existing = (store.getState().waivers || []).find((w) => w.id === wavId);
        if (existing && !canAccessAuthority(actor, existing.authority)) {
          sendJson(res, 403, { error: 'Authority scope denied', code: 'AUTHORITY_SCOPE_DENIED' });
          return;
        }
        const body = await readJsonBody(req);
        const result = store.mutate((st) => approveWaiver(st, wavId, body, actor));
        await dispatchEvent('waiver.approved', { waiverId: result.waiver.id }, result.waiver.authority);
        sendJson(res, 200, result);
        return;
      }

      // Governance Freeze & Posture Radar & Signing Key Rotation
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireActor(req, 'governance:freeze');
        const body = await readJsonBody(req);
        const gov = store.mutate((st) => setGovernanceFreeze(st, body, actor));
        await dispatchEvent('governance.freeze_changed', { scope: body.scope || 'GLOBAL', frozen: Boolean(body.frozen) }, 'ALL');
        sendJson(res, 200, { governance: gov });
        return;
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireActor(req, 'radar:run');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => runPostureRadar(st, actor, { bypassCooldown: Boolean(body.bypassCooldown && actor.role === 'ADMIN') }));
        await dispatchEvent('radar.completed', { runId: result.runId, passingPrograms: result.passingPrograms }, actor.authorityScope || 'ALL');
        sendJson(res, 200, result);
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
            authorityScope: 'ALL',
            resourceType: 'jwks',
            resourceId: rotated.kid,
            summary: `Rotated Ed25519 signing key to ${rotated.kid} (previous key retained for zero-downtime verification)`,
          });
          return rotated;
        });
        sendJson(res, 200, { activeKid: nextKey.kid, jwks: getJwksDocument(store.getState()) });
        return;
      }

      // Airworthiness Evidence Vault (AES-256-GCM AAD, 15-yr retention)
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireActor(req, 'vault:read');
        const state = store.getState();
        const records = ((state.vault && state.vault.records) || [])
          .filter((r) => canAccessAuthority(actor, r.authority))
          .map(sanitizeVaultMeta);
        sendJson(res, 200, { activeKekId: state.vault ? state.vault.activeKekId : null, records });
        return;
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireActor(req, 'vault:write');
        const body = await readJsonBody(req);
        assertNoCrewPassengerPii(body);
        const auth = String(body.authority || 'EASA_EU').toUpperCase();
        if (!canAccessAuthority(actor, auth)) {
          sendJson(res, 403, { error: 'Authority scope denied', code: 'AUTHORITY_SCOPE_DENIED' });
          return;
        }
        const meta = store.mutate((st) => {
          const saved = storeVaultDocument(st, body, actor);
          appendAudit(st, {
            action: 'VAULT_EVIDENCE_STORED',
            actorId: actor.id,
            actorRole: actor.role,
            authorityScope: saved.authority,
            resourceType: 'vault',
            resourceId: saved.id,
            summary: `Encrypted airworthiness evidence "${saved.title}" (${saved.retentionMonths}m retention)`,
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
            action: 'VAULT_KEK_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            authorityScope: 'ALL',
            resourceType: 'vault',
            resourceId: rot.newKekId,
            summary: `Rotated Vault KEK from ${rot.oldKekId} to ${rot.newKekId} (${rot.rewrapped} DEKs rewrapped)`,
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
        if (rec && !canAccessAuthority(actor, rec.authority)) {
          sendJson(res, 403, { error: 'Authority scope denied', code: 'AUTHORITY_SCOPE_DENIED' });
          return;
        }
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
            action: resMeta.legalHold ? 'VAULT_LEGAL_HOLD_SET' : 'VAULT_LEGAL_HOLD_RELEASED',
            actorId: actor.id,
            actorRole: actor.role,
            authorityScope: resMeta.authority,
            resourceType: 'vault',
            resourceId: resMeta.id,
            summary: `${resMeta.legalHold ? 'Placed' : 'Released'} Legal Hold on ${resMeta.id}`,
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
            action: 'VAULT_DOCUMENT_SHREDDED',
            actorId: actor.id,
            actorRole: actor.role,
            authorityScope: resMeta.authority,
            resourceType: 'vault',
            resourceId: resMeta.id,
            summary: `Cryptographically shredded expired vault document ${resMeta.id}`,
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
          .filter((i) => canAccessAuthority(actor, i.authority))
          .map((i) => ({
            id: i.id,
            programId: i.programId,
            authority: i.authority,
            recipientName: i.recipientName,
            recipientRole: i.recipientRole,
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
        const prog = getProgramOrThrow(store.getState(), body.programId);
        assertProgramAuthorityScope(actor, prog);
        const created = store.mutate((st) => createPortalInvite(st, body, actor));
        sendJson(res, 201, created);
        return;
      }

      const invRevokeMatch = pathname.match(/^\/api\/portal-invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && invRevokeMatch) {
        const actor = requireActor(req, 'portal:admin');
        const invId = decodeURIComponent(invRevokeMatch[1]);
        const updated = store.mutate((st) => {
          const inv = (st.portalInvites || []).find((i) => i.id === invId);
          if (!inv) {
            const err = new Error(`Portal invite "${invId}" not found`);
            err.status = 404;
            throw err;
          }
          inv.status = 'REVOKED';
          appendAudit(st, {
            action: 'PORTAL_INVITE_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            authorityScope: inv.authority,
            resourceType: 'portal_invite',
            resourceId: inv.id,
            summary: `Revoked DER/Supplier portal invite ${inv.id}`,
          });
          return { id: inv.id, status: inv.status };
        });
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
            authorityScope: 'ALL',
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
            authorityScope: 'ALL',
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
      if (method === 'GET' && pathname === '/api/exports/programs.csv') {
        const actor = requireActor(req, 'exports:read');
        const state = store.getState();
        const programs = (state.programs || []).filter((p) => canAccessAuthority(actor, p.authority));
        sendText(res, 200, exportProgramsCsv(state, programs), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="avsecforge-programs.csv"',
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/sra.csv') {
        const actor = requireActor(req, 'exports:read');
        const threats = (store.getState().sraThreats || []).filter((s) => canAccessAuthority(actor, s.authority));
        sendText(res, 200, exportSraRegisterCsv(threats), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="avsecforge-do326a-sra.csv"',
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/fls.csv') {
        const actor = requireActor(req, 'exports:read');
        const loads = (store.getState().flsPackages || []).filter((f) => canAccessAuthority(actor, f.authority));
        sendText(res, 200, exportFlsLoadsCsv(loads), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="avsecforge-do355-fls.csv"',
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/occurrences.csv') {
        const actor = requireActor(req, 'exports:read');
        const occs = (store.getState().occurrences || []).filter((o) => canAccessAuthority(actor, o.authority));
        sendText(res, 200, exportOccurrencesCsv(occs), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="avsecforge-eccairs2-occurrences.csv"',
        });
        return;
      }

      // Audit Trail & Integrity Check
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireActor(req, 'audit:read');
        const state = store.getState();
        const entries = (state.auditLog || [])
          .filter((a) => canAccessAuthority(actor, a.authorityScope))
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
        ...(err.findings ? { findings: err.findings } : {}),
        ...(err.missingControls ? { missingControls: err.missingControls } : {}),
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
  const port = Number(process.env.PORT || 3109);
  const host = process.env.HOST || '127.0.0.1';
  const instance = createServer({
    dataFile: process.env.AVSECFORGE_DATA_FILE,
    allowLoopbackWebhooks: process.env.AVSECFORGE_ALLOW_LOOPBACK_WEBHOOKS === '1',
  });
  instance.listen(port, host).then(({ url }) => {
    console.log(`AvSecForge (EASA Part-IS & DO-326A/DO-355 Studio) listening on ${url}`);
  });
}

module.exports = { createServer };
