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
  randomId,
  hashSecretPin,
  verifySecretPin,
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
  canAccessDivision,
} = require('./security');
const {
  NON_WAIVABLE_CONTROLS,
  EXPORT_DIVISIONS,
  isProscribed1261Country,
  evaluateTechDataEnclave,
  evaluateTcpAudit,
  evaluateDeemedExportRequest,
  computeVsdClocks,
} = require('./itar-engine');
const {
  createProgramWithControls,
  evaluateProgramGate,
  buildExportOverview,
} = require('./compliance-engine');
const {
  ensureVaultKeys,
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
  buildExportDossierBundle,
  exportProgramDossierHtml,
  exportEnclavesCsv,
  exportIncidentsCsv,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
};

function applySecurityHeaders(res) {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'"
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
}

function sendJson(res, status, data) {
  applySecurityHeaders(res);
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}

function sendBuffer(res, status, contentType, buf, extraHeaders = {}) {
  applySecurityHeaders(res);
  res.writeHead(status, { 'Content-Type': contentType, 'Content-Length': buf.length, ...extraHeaders });
  res.end(buf);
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
      if (chunks.length === 0) return resolve({});
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        const parsed = JSON.parse(raw);
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') { reject(err); return; }
        const bad = new Error('Invalid JSON payload');
        bad.status = 400;
        bad.code = 'INVALID_JSON';
        reject(bad);
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, filename) {
  const fullPath = path.join(PUBLIC_DIR, filename);
  if (!fs.existsSync(fullPath)) return sendJson(res, 404, { error: 'Asset not found', code: 'NOT_FOUND' });
  const ext = path.extname(filename).toLowerCase();
  return sendBuffer(res, 200, MIME_TYPES[ext] || 'application/octet-stream', fs.readFileSync(fullPath));
}

function requireAuth(state, req, permission) {
  const actor = authenticateActor(state, req.headers['x-api-key'] || '');
  if (!actor) {
    const err = new Error('Valid X-API-Key header required');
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

function assertDivisionAccess(actor, divisionScope) {
  if (!canAccessDivision(actor, divisionScope)) {
    const err = new Error(`Actor scope "${actor.regionScope}" cannot access division "${divisionScope}"`);
    err.status = 403;
    err.code = 'REGION_FORBIDDEN';
    throw err;
  }
}

function assertDualControl(createdBy, actor) {
  if (createdBy && actor && createdBy === actor.id) {
    const err = new Error('Separation of Duties (SoD) violation: creator cannot self-approve');
    err.status = 409;
    err.code = 'SOD_VIOLATION';
    throw err;
  }
}

function createITARForgeServer(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'itarforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();
  const webhookOpts = { allowLoopback: allowLoopbackWebhooks };

  function findProgram(state, programId) {
    const prg = (state.programs || []).find((p) => p.id === programId);
    if (!prg) {
      const err = new Error(`Export program "${programId}" not found`);
      err.status = 404;
      err.code = 'PROGRAM_NOT_FOUND';
      throw err;
    }
    return prg;
  }

  async function handleRequest(req, res) {
    const parsedUrl = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = parsedUrl.pathname;
    const method = req.method.toUpperCase();
    const state = store.getState();

    if (method === 'GET' && pathname === '/') return serveStaticFile(res, 'index.html');
    if (method === 'GET' && pathname === '/portal') return serveStaticFile(res, 'portal.html');
    if (method === 'GET' && pathname === '/styles.css') return serveStaticFile(res, 'styles.css');
    if (method === 'GET' && pathname === '/app.js') return serveStaticFile(res, 'app.js');
    if (method === 'GET' && pathname === '/portal.js') return serveStaticFile(res, 'portal.js');
    if (method === 'GET' && pathname === '/widget.js') return serveStaticFile(res, 'widget.js');

    if (method === 'GET' && pathname === '/health') {
      return sendJson(res, 200, {
        ok: true,
        product: 'ITARForge',
        version: '1.0.0',
        standards: ['US ITAR 22 CFR 120-130', 'US EAR 15 CFR 730-774', '22 CFR 126.1', 'DDTC VSD 22 CFR 127.12'],
        ts: new Date().toISOString(),
      });
    }
    if (method === 'GET' && pathname === '/.well-known/jwks.json') return sendJson(res, 200, getJwksDocument(state));

    if (method === 'GET' && pathname === '/api/public/posture') {
      const ov = buildExportOverview(state, { regionScope: 'ALL' });
      return sendJson(res, 200, {
        product: 'ITARForge',
        totalPrograms: ov.totalPrograms,
        programsPassed: ov.programsPassed,
        programsBlocked: ov.programsBlocked,
        programsFrozen: ov.programsFrozen,
        totalEnclaves: ov.totalEnclaves,
        generatedAt: new Date().toISOString(),
      });
    }

    // External Zero-Leakage Portal
    if (method === 'POST' && pathname === '/api/portal/login') {
      const body = await readJsonBody(req);
      const inviteCode = String(body.inviteCode || '').trim().toUpperCase();
      const pin = String(body.pin || '').trim();
      const invite = (state.portalInvites || []).find((i) => i.inviteCode.toUpperCase() === inviteCode && i.status === 'ACTIVE');
      if (!invite || !verifySecretPin(pin, invite.pinHash)) {
        return sendJson(res, 401, { error: 'Invalid invite code or PIN', code: 'PORTAL_AUTH_FAILED' });
      }
      if (invite.expiresAt && new Date(invite.expiresAt).getTime() < Date.now()) {
        return sendJson(res, 401, { error: 'Portal invite expired', code: 'INVITE_EXPIRED' });
      }
      const signed = signPortalToken(state, {
        inviteId: invite.id,
        inviteCode: invite.inviteCode,
        programId: invite.programId,
        portalRole: invite.portalRole,
        organization: invite.organization,
      });
      store.mutate((s) => {
        appendAudit(s, {
          action: 'PORTAL_LOGIN',
          actorId: invite.id,
          actorRole: invite.portalRole,
          regionScope: invite.divisionScope,
          resourceType: 'portal_invite',
          resourceId: invite.id,
          summary: `External portal login for ${invite.organization}`,
        });
      });
      return sendJson(res, 200, {
        token: signed.token,
        jti: signed.payload.jti,
        expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
        portalRole: invite.portalRole,
        organization: invite.organization,
        programId: invite.programId,
      });
    }

    if (method === 'GET' && pathname === '/api/portal/dossier') {
      const verified = verifyPortalToken(state, req.headers['x-portal-token'] || '');
      if (!verified.valid) return sendJson(res, 401, { error: `Portal session invalid: ${verified.reason}`, code: 'PORTAL_UNAUTHORIZED' });
      const bundle = buildExportDossierBundle(state, verified.payload.programId);
      return sendJson(res, 200, {
        portalRole: verified.payload.portalRole,
        organization: verified.payload.organization,
        program: {
          id: bundle.program.id,
          name: bundle.program.name,
          contractorName: bundle.program.contractorName,
          classificationCode: bundle.program.classificationCode,
          ddtcRegistrantCode: bundle.program.ddtcRegistrantCode,
          cageCode: bundle.program.cageCode,
          certificationStatus: bundle.program.certificationStatus,
          certificateToken: bundle.program.certificateToken,
        },
        gate: bundle.gate,
        enclavesCount: bundle.enclaves.length,
        controlsPassed: bundle.gate.controlsPassed,
        controlsTotal: bundle.gate.controlsTotal,
        defenseVendors: bundle.defenseVendors.map((v) => ({
          id: v.id,
          vendorName: v.vendorName,
          ddtcCode: v.ddtcCode,
          ddtcRegisteredVerified: v.ddtcRegisteredVerified,
          approvalStatus: v.approvalStatus,
        })),
        auditChainValid: bundle.auditChainVerification.valid,
        jwks: bundle.jwks,
      });
    }

    if (method === 'POST' && pathname === '/api/portal/vendor-submission') {
      const verified = verifyPortalToken(state, req.headers['x-portal-token'] || '');
      if (!verified.valid) return sendJson(res, 401, { error: `Portal session invalid: ${verified.reason}`, code: 'PORTAL_UNAUTHORIZED' });
      if (verified.payload.portalRole !== 'DEFENSE_SUBTIER_SUPPLIER') {
        return sendJson(res, 403, { error: 'Only DEFENSE_SUBTIER_SUPPLIER invites may submit DDTC flow-down attestations', code: 'FORBIDDEN' });
      }
      const body = await readJsonBody(req);
      const program = findProgram(state, verified.payload.programId);
      const vendor = store.mutate((s) => {
        const rec = {
          id: randomId('vnd'),
          programId: program.id,
          divisionScope: program.divisionScope,
          vendorName: String(body.vendorName || verified.payload.organization).trim(),
          ddtcCode: String(body.ddtcCode || 'M-55901').trim(),
          cageCode: String(body.cageCode || '7ORB3').trim(),
          ddtcRegisteredVerified: Boolean(body.ddtcRegisteredVerified),
          flowDownSigned: Boolean(body.flowDownSigned),
          approvalStatus: 'PENDING_EO_REVIEW',
          certificateToken: null,
          submittedViaPortal: true,
          createdBy: verified.payload.inviteId,
          approvedBy: null,
          createdAt: new Date().toISOString(),
          approvedAt: null,
        };
        s.defenseVendors.unshift(rec);
        appendAudit(s, {
          action: 'PORTAL_VENDOR_SUBMITTED',
          actorId: verified.payload.inviteId,
          actorRole: verified.payload.portalRole,
          regionScope: program.divisionScope,
          resourceType: 'defense_vendor',
          resourceId: rec.id,
          summary: `Sub-tier supplier "${rec.vendorName}" submitted DDTC flow-down attestation`,
        });
        return rec;
      });
      sseHub.broadcast('vendor.submitted', { vendorId: vendor.id, programId: program.id }, program.divisionScope);
      await emitWebhookEvent(state, 'vendor.submitted', { vendorId: vendor.id, programId: program.id }, webhookOpts);
      store.save();
      return sendJson(res, 201, { vendor });
    }

    if (method === 'GET' && pathname === '/api/events') {
      const actor = authenticateActor(state, req.headers['x-api-key'] || parsedUrl.searchParams.get('apiKey') || '');
      if (!actor) return sendJson(res, 401, { error: 'Valid X-API-Key required for SSE stream', code: 'UNAUTHORIZED' });
      applySecurityHeaders(res);
      res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
      sseHub.addClient(res, actor);
      return;
    }

    if (method === 'GET' && pathname === '/api/overview') {
      const actor = requireAuth(state, req, 'overview:read');
      return sendJson(res, 200, buildExportOverview(state, actor));
    }

    if (method === 'GET' && pathname === '/api/programs') {
      const actor = requireAuth(state, req, 'programs:read');
      const items = (state.programs || [])
        .filter((p) => canAccessDivision(actor, p.divisionScope))
        .map((p) => ({ ...p, gate: evaluateProgramGate(state, p.id) }));
      return sendJson(res, 200, { programs: items });
    }

    if (method === 'POST' && pathname === '/api/programs') {
      const actor = requireAuth(state, req, 'programs:write');
      const body = await readJsonBody(req);
      if (body.divisionScope) assertDivisionAccess(actor, body.divisionScope);
      const program = store.mutate((s) => {
        const created = createProgramWithControls(s, body, actor);
        assertDivisionAccess(actor, created.divisionScope);
        appendAudit(s, {
          action: 'PROGRAM_REGISTERED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: created.divisionScope,
          resourceType: 'program',
          resourceId: created.id,
          summary: `Registered ${created.classificationCode} program "${created.name}"`,
        });
        return created;
      });
      sseHub.broadcast('program.registered', { programId: program.id }, program.divisionScope);
      await emitWebhookEvent(state, 'program.registered', { programId: program.id }, webhookOpts);
      store.save();
      return sendJson(res, 201, { program, gate: evaluateProgramGate(state, program.id) });
    }

    let match = pathname.match(/^\/api\/programs\/([^/]+)\/gate$/);
    if (method === 'GET' && match) {
      const actor = requireAuth(state, req, 'programs:read');
      const program = findProgram(state, decodeURIComponent(match[1]));
      assertDivisionAccess(actor, program.divisionScope);
      return sendJson(res, 200, evaluateProgramGate(state, program.id));
    }

    match = pathname.match(/^\/api\/programs\/([^/]+)\/certify$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'programs:certify');
      const program = findProgram(state, decodeURIComponent(match[1]));
      assertDivisionAccess(actor, program.divisionScope);
      const body = await readJsonBody(req);
      const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, ['ITAR_EAR_PROGRAM_CERTIFIED']);
      const gate = evaluateProgramGate(state, program.id);
      if (gate.decision !== 'PASS') {
        return sendJson(res, 409, { error: `Program "${program.name}" cannot be certified while gate is ${gate.decision}`, code: 'PROGRAM_GATE_NOT_PASSED', gate });
      }
      const result = store.mutate((s) => {
        const target = findProgram(s, program.id);
        const signed = signCertificate(s, 'ITPR1', {
          programId: target.id,
          classificationCode: target.classificationCode,
          ddtcRegistrantCode: target.ddtcRegistrantCode,
          decision: 'PASS',
          esig,
        });
        target.certificationStatus = 'CERTIFIED';
        target.certificateToken = signed.token;
        target.certifiedAt = esig.signedAt;
        target.certifiedBy = actor.id;
        target.updatedAt = esig.signedAt;
        appendAudit(s, {
          action: 'PROGRAM_CERTIFIED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: target.divisionScope,
          resourceType: 'program',
          resourceId: target.id,
          summary: `Certified export program "${target.name}" with Ed25519 ITPR1`,
        });
        return { program: target, certificateToken: signed.token, kid: signed.kid, esig };
      });
      sseHub.broadcast('program.certified', { programId: program.id }, program.divisionScope);
      await emitWebhookEvent(state, 'program.certified', { programId: program.id, certificateToken: result.certificateToken }, webhookOpts);
      store.save();
      return sendJson(res, 200, result);
    }

    match = pathname.match(/^\/api\/programs\/([^/]+)\/dossier$/);
    if (method === 'GET' && match) {
      const actor = requireAuth(state, req, 'exports:read');
      const program = findProgram(state, decodeURIComponent(match[1]));
      assertDivisionAccess(actor, program.divisionScope);
      return sendJson(res, 200, buildExportDossierBundle(state, program.id));
    }

    match = pathname.match(/^\/api\/programs\/([^/]+)\/dossier\.html$/);
    if (method === 'GET' && match) {
      const actor = requireAuth(state, req, 'exports:read');
      const program = findProgram(state, decodeURIComponent(match[1]));
      assertDivisionAccess(actor, program.divisionScope);
      return sendBuffer(res, 200, 'text/html; charset=utf-8', Buffer.from(exportProgramDossierHtml(state, program.id), 'utf8'));
    }

    if (method === 'GET' && pathname === '/api/controls') {
      const actor = requireAuth(state, req, 'controls:read');
      const programId = parsedUrl.searchParams.get('programId');
      const allowed = new Set((state.programs || []).filter((p) => canAccessDivision(actor, p.divisionScope)).map((p) => p.id));
      return sendJson(res, 200, { controls: (state.controls || []).filter((c) => allowed.has(c.programId) && (!programId || c.programId === programId)) });
    }

    match = pathname.match(/^\/api\/controls\/([^/]+)$/);
    if (method === 'PATCH' && match) {
      const actor = requireAuth(state, req, 'controls:write');
      const controlId = decodeURIComponent(match[1]);
      const body = await readJsonBody(req);
      const updated = store.mutate((s) => {
        const ctrl = (s.controls || []).find((c) => c.id === controlId);
        if (!ctrl) { const e = new Error('Control not found'); e.status = 404; e.code = 'CONTROL_NOT_FOUND'; throw e; }
        const prg = findProgram(s, ctrl.programId);
        assertDivisionAccess(actor, prg.divisionScope);
        const nextStatus = String(body.status || ctrl.status).toUpperCase();
        if (!['OPEN', 'IN_PROGRESS', 'PASSED'].includes(nextStatus)) {
          const e = new Error(`Invalid status "${nextStatus}"`); e.status = 400; e.code = 'INVALID_CONTROL_STATUS'; throw e;
        }
        ctrl.status = nextStatus;
        if (body.evidenceNote !== undefined) ctrl.evidenceNote = String(body.evidenceNote);
        ctrl.updatedBy = actor.id;
        ctrl.updatedAt = new Date().toISOString();
        appendAudit(s, {
          action: 'CONTROL_UPDATED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: prg.divisionScope,
          resourceType: 'control',
          resourceId: ctrl.id,
          summary: `Control ${ctrl.code} set to ${ctrl.status}`,
        });
        return ctrl;
      });
      return sendJson(res, 200, { control: updated });
    }

    // Technical Data Enclaves
    if (method === 'GET' && pathname === '/api/enclaves') {
      const actor = requireAuth(state, req, 'enclaves:read');
      const programId = parsedUrl.searchParams.get('programId');
      const items = (state.enclaves || [])
        .filter((e) => canAccessDivision(actor, e.divisionScope) && (!programId || e.programId === programId))
        .map((e) => ({ ...e, evaluation: evaluateTechDataEnclave(e) }));
      return sendJson(res, 200, { enclaves: items });
    }

    if (method === 'POST' && pathname === '/api/enclaves') {
      const actor = requireAuth(state, req, 'enclaves:write');
      const body = await readJsonBody(req);
      const program = findProgram(state, body.programId);
      assertDivisionAccess(actor, program.divisionScope);
      const created = store.mutate((s) => {
        const rec = {
          id: randomId('enc'),
          programId: program.id,
          divisionScope: program.divisionScope,
          name: String(body.name || 'US Sovereign Technical Data Enclave').trim(),
          hostingPlatform: String(body.hostingPlatform || 'AWS_GOVCLOUD_US').toUpperCase(),
          usPersonSysAdminsOnly: Boolean(body.usPersonSysAdminsOnly),
          fips1403Encrypted: Boolean(body.fips1403Encrypted),
          usSoilOnlyHosting: Boolean(body.usSoilOnlyHosting),
          zero1261Access: Boolean(body.zero1261Access),
          tcpBannerEnforced: Boolean(body.tcpBannerEnforced),
          dlpPolicySha256: String(body.dlpPolicySha256 || '').trim(),
          approvalStatus: 'PENDING_REVIEW',
          certificateToken: null,
          createdBy: actor.id,
          approvedBy: null,
          createdAt: new Date().toISOString(),
          approvedAt: null,
        };
        s.enclaves.unshift(rec);
        appendAudit(s, {
          action: 'ENCLAVE_REGISTERED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: program.divisionScope,
          resourceType: 'enclave',
          resourceId: rec.id,
          summary: `Registered tech-data enclave "${rec.name}"`,
        });
        return rec;
      });
      return sendJson(res, 201, { enclave: created, evaluation: evaluateTechDataEnclave(created) });
    }

    match = pathname.match(/^\/api\/enclaves\/([^/]+)\/approve$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'enclaves:approve');
      const enclaveId = decodeURIComponent(match[1]);
      const body = await readJsonBody(req);
      const existing = (state.enclaves || []).find((e) => e.id === enclaveId);
      if (!existing) return sendJson(res, 404, { error: 'Enclave not found', code: 'ENCLAVE_NOT_FOUND' });
      assertDivisionAccess(actor, existing.divisionScope);
      assertDualControl(existing.createdBy, actor);
      const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, ['TECH_DATA_ENCLAVE_APPROVED']);

      const candidate = {
        ...existing,
        usPersonSysAdminsOnly: body.usPersonSysAdminsOnly !== undefined ? Boolean(body.usPersonSysAdminsOnly) : existing.usPersonSysAdminsOnly,
        fips1403Encrypted: body.fips1403Encrypted !== undefined ? Boolean(body.fips1403Encrypted) : existing.fips1403Encrypted,
        usSoilOnlyHosting: body.usSoilOnlyHosting !== undefined ? Boolean(body.usSoilOnlyHosting) : existing.usSoilOnlyHosting,
        zero1261Access: body.zero1261Access !== undefined ? Boolean(body.zero1261Access) : existing.zero1261Access,
        tcpBannerEnforced: body.tcpBannerEnforced !== undefined ? Boolean(body.tcpBannerEnforced) : existing.tcpBannerEnforced,
        dlpPolicySha256: body.dlpPolicySha256 !== undefined ? String(body.dlpPolicySha256).trim() : existing.dlpPolicySha256,
      };
      const ev = evaluateTechDataEnclave(candidate);
      if (!ev.compliant) {
        return sendJson(res, 409, { error: 'Enclave failed 22 CFR §120.54 / §126.1 technical data controls', code: 'ENCLAVE_NON_COMPLIANT', issues: ev.issues });
      }
      const approved = store.mutate((s) => {
        const target = s.enclaves.find((e) => e.id === enclaveId);
        Object.assign(target, candidate);
        const signed = signCertificate(s, 'ITEN1', { enclaveId: target.id, programId: target.programId, dlpPolicySha256: target.dlpPolicySha256, esig });
        target.approvalStatus = 'APPROVED';
        target.certificateToken = signed.token;
        target.approvedBy = actor.id;
        target.approvedAt = esig.signedAt;
        appendAudit(s, {
          action: 'ENCLAVE_APPROVED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: target.divisionScope,
          resourceType: 'enclave',
          resourceId: target.id,
          summary: `Approved tech-data enclave "${target.name}" with Ed25519 ITEN1`,
        });
        return { enclave: target, certificateToken: signed.token, kid: signed.kid, esig };
      });
      return sendJson(res, 200, approved);
    }

    // TCP Audits
    if (method === 'GET' && pathname === '/api/audits') {
      const actor = requireAuth(state, req, 'audits:read');
      return sendJson(res, 200, {
        audits: (state.tcpAudits || []).filter((a) => canAccessDivision(actor, a.divisionScope)).map((a) => ({ ...a, evaluation: evaluateTcpAudit(a) })),
      });
    }

    if (method === 'POST' && pathname === '/api/audits') {
      const actor = requireAuth(state, req, 'audits:write');
      const body = await readJsonBody(req);
      const program = findProgram(state, body.programId);
      assertDivisionAccess(actor, program.divisionScope);
      const created = store.mutate((s) => {
        const rec = {
          id: randomId('aud'),
          programId: program.id,
          divisionScope: program.divisionScope,
          stage: String(body.stage || 'ANNUAL_DDTC_TCP_AUDIT').toUpperCase(),
          title: String(body.title || 'Annual ITAR/EAR Technology Control Plan Audit').trim(),
          empoweredOfficialDesignated: Boolean(body.empoweredOfficialDesignated),
          jurisdictionMatrixCurrent: Boolean(body.jurisdictionMatrixCurrent),
          foreignPersonSegregationVerified: Boolean(body.foreignPersonSegregationVerified),
          daysSinceLastTrainingAudit: Number(body.daysSinceLastTrainingAudit ?? 999),
          open1261Findings: Number(body.open1261Findings ?? 0),
          tcpPlanSha256: String(body.tcpPlanSha256 || '').trim(),
          approvalStatus: 'PENDING_REVIEW',
          certificateToken: null,
          createdBy: actor.id,
          approvedBy: null,
          createdAt: new Date().toISOString(),
          approvedAt: null,
        };
        s.tcpAudits.unshift(rec);
        appendAudit(s, { action: 'TCP_AUDIT_SUBMITTED', actorId: actor.id, actorRole: actor.role, regionScope: program.divisionScope, resourceType: 'tcp_audit', resourceId: rec.id, summary: `Submitted TCP audit "${rec.title}"` });
        return rec;
      });
      return sendJson(res, 201, { audit: created, evaluation: evaluateTcpAudit(created) });
    }

    match = pathname.match(/^\/api\/audits\/([^/]+)\/approve$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'audits:approve');
      const auditId = decodeURIComponent(match[1]);
      const body = await readJsonBody(req);
      const existing = (state.tcpAudits || []).find((a) => a.id === auditId);
      if (!existing) return sendJson(res, 404, { error: 'Audit not found', code: 'AUDIT_NOT_FOUND' });
      assertDivisionAccess(actor, existing.divisionScope);
      assertDualControl(existing.createdBy, actor);
      const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, ['TCP_ANNUAL_AUDIT_APPROVED']);
      const candidate = {
        ...existing,
        empoweredOfficialDesignated: body.empoweredOfficialDesignated !== undefined ? Boolean(body.empoweredOfficialDesignated) : existing.empoweredOfficialDesignated,
        jurisdictionMatrixCurrent: body.jurisdictionMatrixCurrent !== undefined ? Boolean(body.jurisdictionMatrixCurrent) : existing.jurisdictionMatrixCurrent,
        foreignPersonSegregationVerified: body.foreignPersonSegregationVerified !== undefined ? Boolean(body.foreignPersonSegregationVerified) : existing.foreignPersonSegregationVerified,
        daysSinceLastTrainingAudit: body.daysSinceLastTrainingAudit !== undefined ? Number(body.daysSinceLastTrainingAudit) : existing.daysSinceLastTrainingAudit,
        open1261Findings: body.open1261Findings !== undefined ? Number(body.open1261Findings) : existing.open1261Findings,
        tcpPlanSha256: body.tcpPlanSha256 !== undefined ? String(body.tcpPlanSha256).trim() : existing.tcpPlanSha256,
      };
      const ev = evaluateTcpAudit(candidate);
      if (!ev.compliant) return sendJson(res, 409, { error: 'TCP audit failed compliance checks', code: 'AUDIT_NON_COMPLIANT', issues: ev.issues });
      const approved = store.mutate((s) => {
        const target = s.tcpAudits.find((a) => a.id === auditId);
        Object.assign(target, candidate);
        const signed = signCertificate(s, 'ITAU1', { auditId: target.id, programId: target.programId, daysSinceLastTrainingAudit: target.daysSinceLastTrainingAudit, esig });
        target.approvalStatus = 'APPROVED';
        target.certificateToken = signed.token;
        target.approvedBy = actor.id;
        target.approvedAt = esig.signedAt;
        appendAudit(s, { action: 'TCP_AUDIT_APPROVED', actorId: actor.id, actorRole: actor.role, regionScope: target.divisionScope, resourceType: 'tcp_audit', resourceId: target.id, summary: `Approved TCP audit "${target.title}" with Ed25519 ITAU1` });
        return { audit: target, certificateToken: signed.token, kid: signed.kid, esig };
      });
      return sendJson(res, 200, approved);
    }

    // Deemed-Export & TAA Access Requests
    if (method === 'GET' && pathname === '/api/deemed-exports') {
      const actor = requireAuth(state, req, 'deemed:read');
      return sendJson(res, 200, {
        deemedExports: (state.deemedExports || []).filter((d) => canAccessDivision(actor, d.divisionScope)).map((d) => ({ ...d, evaluation: evaluateDeemedExportRequest(d) })),
      });
    }

    if (method === 'POST' && pathname === '/api/deemed-exports') {
      const actor = requireAuth(state, req, 'deemed:write');
      const body = await readJsonBody(req);
      const program = findProgram(state, body.programId);
      assertDivisionAccess(actor, program.divisionScope);
      const cc = String(body.nationalityCountryCode || '').trim().toUpperCase();
      if (!body.verifiedUsPerson && isProscribed1261Country(cc) && body.enforceHardBlock) {
        return sendJson(res, 403, { error: `22 CFR §126.1 HARD BLOCK: "${cc}" is a proscribed destination`, code: 'ITAR_126_1_PROSCRIBED_COUNTRY' });
      }
      const created = store.mutate((s) => {
        const rec = {
          id: randomId('de'),
          programId: program.id,
          divisionScope: program.divisionScope,
          personName: String(body.personName || 'Technical Engineer').trim(),
          nationalityCountryCode: cc || 'US',
          verifiedUsPerson: Boolean(body.verifiedUsPerson),
          validLicenseOrTaaRef: String(body.validLicenseOrTaaRef || '').trim(),
          empoweredOfficialAuthorized: Boolean(body.empoweredOfficialAuthorized),
          scopedRepoIsolationVerified: Boolean(body.scopedRepoIsolationVerified),
          approvalStatus: 'PENDING_REVIEW',
          certificateToken: null,
          createdBy: actor.id,
          approvedBy: null,
          createdAt: new Date().toISOString(),
          approvedAt: null,
        };
        s.deemedExports.unshift(rec);
        appendAudit(s, { action: 'DEEMED_EXPORT_REQUESTED', actorId: actor.id, actorRole: actor.role, regionScope: program.divisionScope, resourceType: 'deemed_export', resourceId: rec.id, summary: `Logged deemed-export check for ${rec.personName} (${rec.nationalityCountryCode})` });
        return rec;
      });
      return sendJson(res, 201, { deemedExport: created, evaluation: evaluateDeemedExportRequest(created) });
    }

    match = pathname.match(/^\/api\/deemed-exports\/([^/]+)\/approve$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'deemed:approve');
      const reqId = decodeURIComponent(match[1]);
      const body = await readJsonBody(req);
      const existing = (state.deemedExports || []).find((d) => d.id === reqId);
      if (!existing) return sendJson(res, 404, { error: 'Deemed-export request not found', code: 'DEEMED_EXPORT_NOT_FOUND' });
      assertDivisionAccess(actor, existing.divisionScope);
      assertDualControl(existing.createdBy, actor);
      const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, ['DEEMED_EXPORT_TAA_APPROVED']);
      const candidate = {
        ...existing,
        nationalityCountryCode: body.nationalityCountryCode !== undefined ? String(body.nationalityCountryCode).trim().toUpperCase() : existing.nationalityCountryCode,
        verifiedUsPerson: body.verifiedUsPerson !== undefined ? Boolean(body.verifiedUsPerson) : existing.verifiedUsPerson,
        validLicenseOrTaaRef: body.validLicenseOrTaaRef !== undefined ? String(body.validLicenseOrTaaRef).trim() : existing.validLicenseOrTaaRef,
        empoweredOfficialAuthorized: body.empoweredOfficialAuthorized !== undefined ? Boolean(body.empoweredOfficialAuthorized) : existing.empoweredOfficialAuthorized,
        scopedRepoIsolationVerified: body.scopedRepoIsolationVerified !== undefined ? Boolean(body.scopedRepoIsolationVerified) : existing.scopedRepoIsolationVerified,
      };
      const ev = evaluateDeemedExportRequest(candidate);
      if (!ev.compliant) {
        const is1261 = ev.issues.some((i) => i.code === 'ITAR_126_1_PROSCRIBED_COUNTRY');
        return sendJson(res, is1261 ? 403 : 409, {
          error: is1261 ? '22 CFR §126.1 Proscribed Country hard block' : 'Deemed-export request missing TAA/DSP-5 authorization',
          code: is1261 ? 'ITAR_126_1_PROSCRIBED_COUNTRY' : 'DEEMED_EXPORT_NON_COMPLIANT',
          issues: ev.issues,
        });
      }
      const approved = store.mutate((s) => {
        const target = s.deemedExports.find((d) => d.id === reqId);
        Object.assign(target, candidate);
        const signed = signCertificate(s, 'ITDE1', { requestId: target.id, programId: target.programId, nationalityCountryCode: target.nationalityCountryCode, esig });
        target.approvalStatus = 'APPROVED';
        target.certificateToken = signed.token;
        target.approvedBy = actor.id;
        target.approvedAt = esig.signedAt;
        appendAudit(s, { action: 'DEEMED_EXPORT_APPROVED', actorId: actor.id, actorRole: actor.role, regionScope: target.divisionScope, resourceType: 'deemed_export', resourceId: target.id, summary: `Approved deemed-export clearance for ${target.personName} with Ed25519 ITDE1` });
        return { deemedExport: target, certificateToken: signed.token, kid: signed.kid, esig };
      });
      return sendJson(res, 200, approved);
    }

    // DDTC 5-Day Initial & 60-Day Full VSD Incidents
    if (method === 'GET' && pathname === '/api/incidents') {
      const actor = requireAuth(state, req, 'incidents:read');
      return sendJson(res, 200, {
        incidents: (state.incidents || []).filter((i) => canAccessDivision(actor, i.divisionScope)).map((i) => ({ ...i, clocks: computeVsdClocks(i) })),
      });
    }

    if (method === 'POST' && pathname === '/api/incidents') {
      const actor = requireAuth(state, req, 'incidents:write');
      const body = await readJsonBody(req);
      const program = findProgram(state, body.programId);
      assertDivisionAccess(actor, program.divisionScope);
      const created = store.mutate((s) => {
        const now = new Date().toISOString();
        const rec = {
          id: randomId('inc'),
          programId: program.id,
          divisionScope: program.divisionScope,
          category: String(body.category || 'UNAUTHORIZED_TECHNICAL_DATA_EXPORT').toUpperCase(),
          severity: String(body.severity || 'HIGH').toUpperCase(),
          title: String(body.title || 'Potential ITAR/EAR Export Violation').trim(),
          enclaveContained: Boolean(body.enclaveContained),
          detectedAt: body.detectedAt || now,
          ddtcInitialNoticeAt: body.ddtcInitialNoticeAt || null,
          fullVsdSubmittedAt: body.fullVsdSubmittedAt || null,
          status: 'OPEN',
          certificateToken: null,
          createdBy: actor.id,
          closedBy: null,
          createdAt: now,
          closedAt: null,
        };
        s.incidents.unshift(rec);
        appendAudit(s, { action: 'VSD_INCIDENT_LOGGED', actorId: actor.id, actorRole: actor.role, regionScope: program.divisionScope, resourceType: 'incident', resourceId: rec.id, summary: `Logged ${rec.severity} export incident "${rec.title}"` });
        return rec;
      });
      sseHub.broadcast('incident.reported', { incidentId: created.id, programId: program.id }, program.divisionScope);
      await emitWebhookEvent(state, 'incident.reported', { incidentId: created.id, programId: program.id }, webhookOpts);
      store.save();
      return sendJson(res, 201, { incident: created, clocks: computeVsdClocks(created) });
    }

    match = pathname.match(/^\/api\/incidents\/([^/]+)\/notify$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'incidents:write');
      const incidentId = decodeURIComponent(match[1]);
      const body = await readJsonBody(req);
      const updated = store.mutate((s) => {
        const inc = (s.incidents || []).find((i) => i.id === incidentId);
        if (!inc) { const e = new Error('Incident not found'); e.status = 404; e.code = 'INCIDENT_NOT_FOUND'; throw e; }
        assertDivisionAccess(actor, inc.divisionScope);
        const now = new Date().toISOString();
        const channel = String(body.channel || 'DDTC_5DAY_INITIAL').toUpperCase();
        if (channel === 'DDTC_5DAY_INITIAL') inc.ddtcInitialNoticeAt = now;
        else if (channel === 'DDTC_60DAY_FULL_VSD') inc.fullVsdSubmittedAt = now;
        else { const e = new Error(`Unknown VSD channel "${channel}"`); e.status = 400; e.code = 'INVALID_VSD_CHANNEL'; throw e; }
        appendAudit(s, { action: 'VSD_FILING_RECORDED', actorId: actor.id, actorRole: actor.role, regionScope: inc.divisionScope, resourceType: 'incident', resourceId: inc.id, summary: `Recorded ${channel} for incident ${inc.id}` });
        return inc;
      });
      return sendJson(res, 200, { incident: updated, clocks: computeVsdClocks(updated) });
    }

    match = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'incidents:close');
      const incidentId = decodeURIComponent(match[1]);
      const body = await readJsonBody(req);
      const existing = (state.incidents || []).find((i) => i.id === incidentId);
      if (!existing) return sendJson(res, 404, { error: 'Incident not found', code: 'INCIDENT_NOT_FOUND' });
      assertDivisionAccess(actor, existing.divisionScope);
      assertDualControl(existing.createdBy, actor);
      const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, ['DDTC_BIS_VSD_INCIDENT_CLOSED']);
      if (!existing.ddtcInitialNoticeAt && !body.ddtcInitialNoticeAt) {
        return sendJson(res, 409, { error: 'Cannot close reportable export incident before DDTC 5-day initial notice is filed', code: 'DDTC_VSD_NOTICE_REQUIRED' });
      }
      const closed = store.mutate((s) => {
        const target = s.incidents.find((i) => i.id === incidentId);
        if (!target.ddtcInitialNoticeAt && body.ddtcInitialNoticeAt) target.ddtcInitialNoticeAt = body.ddtcInitialNoticeAt;
        if (!target.fullVsdSubmittedAt) target.fullVsdSubmittedAt = esig.signedAt;
        target.enclaveContained = true;
        target.status = 'CLOSED';
        const signed = signCertificate(s, 'ITIN1', { incidentId: target.id, programId: target.programId, ddtcInitialNoticeAt: target.ddtcInitialNoticeAt, esig });
        target.certificateToken = signed.token;
        target.closedBy = actor.id;
        target.closedAt = esig.signedAt;
        appendAudit(s, { action: 'VSD_INCIDENT_CLOSED', actorId: actor.id, actorRole: actor.role, regionScope: target.divisionScope, resourceType: 'incident', resourceId: target.id, summary: `Closed VSD incident "${target.title}" with Ed25519 ITIN1` });
        return { incident: target, certificateToken: signed.token, kid: signed.kid, esig };
      });
      return sendJson(res, 200, closed);
    }

    // Sub-Tier Defense Vendors
    if (method === 'GET' && pathname === '/api/defense-vendors') {
      const actor = requireAuth(state, req, 'vendors:read');
      return sendJson(res, 200, { defenseVendors: (state.defenseVendors || []).filter((v) => canAccessDivision(actor, v.divisionScope)) });
    }

    if (method === 'POST' && pathname === '/api/defense-vendors') {
      const actor = requireAuth(state, req, 'vendors:write');
      const body = await readJsonBody(req);
      const program = findProgram(state, body.programId);
      assertDivisionAccess(actor, program.divisionScope);
      const created = store.mutate((s) => {
        const rec = {
          id: randomId('vnd'),
          programId: program.id,
          divisionScope: program.divisionScope,
          vendorName: String(body.vendorName || 'Sub-Tier Defense Vendor').trim(),
          ddtcCode: String(body.ddtcCode || '').trim(),
          cageCode: String(body.cageCode || '').trim(),
          ddtcRegisteredVerified: Boolean(body.ddtcRegisteredVerified),
          flowDownSigned: Boolean(body.flowDownSigned),
          approvalStatus: 'PENDING_EO_REVIEW',
          certificateToken: null,
          createdBy: actor.id,
          approvedBy: null,
          createdAt: new Date().toISOString(),
          approvedAt: null,
        };
        s.defenseVendors.unshift(rec);
        appendAudit(s, { action: 'VENDOR_REGISTERED', actorId: actor.id, actorRole: actor.role, regionScope: program.divisionScope, resourceType: 'defense_vendor', resourceId: rec.id, summary: `Registered defense vendor "${rec.vendorName}"` });
        return rec;
      });
      return sendJson(res, 201, { defenseVendor: created });
    }

    match = pathname.match(/^\/api\/defense-vendors\/([^/]+)\/approve$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'vendors:approve');
      const vendorId = decodeURIComponent(match[1]);
      const body = await readJsonBody(req);
      const existing = (state.defenseVendors || []).find((v) => v.id === vendorId);
      if (!existing) return sendJson(res, 404, { error: 'Vendor not found', code: 'VENDOR_NOT_FOUND' });
      assertDivisionAccess(actor, existing.divisionScope);
      assertDualControl(existing.createdBy, actor);
      const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, ['DEFENSE_SUBTIER_VENDOR_APPROVED']);
      const nextVerified = body.ddtcRegisteredVerified !== undefined ? Boolean(body.ddtcRegisteredVerified) : existing.ddtcRegisteredVerified;
      if (!nextVerified) {
        return sendJson(res, 409, { error: 'Cannot approve sub-tier defense supplier without verified DDTC registration', code: 'DDTC_REGISTRATION_REQUIRED' });
      }
      const approved = store.mutate((s) => {
        const target = s.defenseVendors.find((v) => v.id === vendorId);
        target.ddtcRegisteredVerified = nextVerified;
        const signed = signCertificate(s, 'ITVN1', { vendorId: target.id, programId: target.programId, vendorName: target.vendorName, esig });
        target.approvalStatus = 'APPROVED';
        target.certificateToken = signed.token;
        target.approvedBy = actor.id;
        target.approvedAt = esig.signedAt;
        appendAudit(s, { action: 'VENDOR_APPROVED', actorId: actor.id, actorRole: actor.role, regionScope: target.divisionScope, resourceType: 'defense_vendor', resourceId: target.id, summary: `Approved defense vendor "${target.vendorName}" with Ed25519 ITVN1` });
        return { defenseVendor: target, certificateToken: signed.token, kid: signed.kid, esig };
      });
      return sendJson(res, 200, approved);
    }

    // Waivers (Non-Waivable Guard on ITAR-126-1 and ITAR-VSD-1)
    if (method === 'GET' && pathname === '/api/waivers') {
      const actor = requireAuth(state, req, 'waivers:read');
      return sendJson(res, 200, { waivers: (state.waivers || []).filter((w) => canAccessDivision(actor, w.divisionScope)) });
    }

    if (method === 'POST' && pathname === '/api/waivers') {
      const actor = requireAuth(state, req, 'waivers:write');
      const body = await readJsonBody(req);
      const program = findProgram(state, body.programId);
      assertDivisionAccess(actor, program.divisionScope);
      const controlCode = String(body.controlCode || '').trim().toUpperCase();
      if (NON_WAIVABLE_CONTROLS.has(controlCode)) {
        return sendJson(res, 403, { error: `Control "${controlCode}" is a non-waivable statutory US ITAR mandate`, code: 'NON_WAIVABLE_STATUTORY_CONTROL' });
      }
      const created = store.mutate((s) => {
        const ttlDays = Math.min(90, Math.max(1, Number(body.durationDays || 30)));
        const rec = {
          id: randomId('wav'),
          programId: program.id,
          divisionScope: program.divisionScope,
          controlCode,
          justification: String(body.justification || 'Compensating export control guardrail active').trim(),
          expiresAt: new Date(Date.now() + ttlDays * 24 * 3600 * 1000).toISOString(),
          status: 'PENDING_APPROVAL',
          certificateToken: null,
          createdBy: actor.id,
          approvedBy: null,
          createdAt: new Date().toISOString(),
          approvedAt: null,
        };
        s.waivers.unshift(rec);
        appendAudit(s, { action: 'WAIVER_REQUESTED', actorId: actor.id, actorRole: actor.role, regionScope: program.divisionScope, resourceType: 'waiver', resourceId: rec.id, summary: `Requested waiver for ${controlCode}` });
        return rec;
      });
      return sendJson(res, 201, { waiver: created });
    }

    match = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'waivers:approve');
      const waiverId = decodeURIComponent(match[1]);
      const body = await readJsonBody(req);
      const existing = (state.waivers || []).find((w) => w.id === waiverId);
      if (!existing) return sendJson(res, 404, { error: 'Waiver not found', code: 'WAIVER_NOT_FOUND' });
      assertDivisionAccess(actor, existing.divisionScope);
      assertDualControl(existing.createdBy, actor);
      const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, ['EXPORT_COMPENSATING_WAIVER_APPROVED']);
      const approved = store.mutate((s) => {
        const target = s.waivers.find((w) => w.id === waiverId);
        const signed = signCertificate(s, 'ITWA1', { waiverId: target.id, programId: target.programId, controlCode: target.controlCode, expiresAt: target.expiresAt, esig });
        target.status = 'APPROVED';
        target.certificateToken = signed.token;
        target.approvedBy = actor.id;
        target.approvedAt = esig.signedAt;
        appendAudit(s, { action: 'WAIVER_APPROVED', actorId: actor.id, actorRole: actor.role, regionScope: target.divisionScope, resourceType: 'waiver', resourceId: target.id, summary: `Approved waiver for ${target.controlCode} with Ed25519 ITWA1` });
        return { waiver: target, certificateToken: signed.token, kid: signed.kid, esig };
      });
      return sendJson(res, 200, approved);
    }

    // Governance Freeze, Radar & JWKS Rotation
    if (method === 'POST' && pathname === '/api/governance/freeze') {
      const actor = requireAuth(state, req, 'governance:freeze');
      const body = await readJsonBody(req);
      const scope = String(body.scope || 'ALL').toUpperCase();
      if (scope !== 'ALL' && !EXPORT_DIVISIONS.has(scope)) return sendJson(res, 400, { error: `Invalid freeze scope "${scope}"`, code: 'INVALID_FREEZE_SCOPE' });
      const freeze = store.mutate((s) => {
        if (!s.freezes) s.freezes = {};
        s.freezes[scope] = { scope, active: Boolean(body.active !== undefined ? body.active : true), reason: String(body.reason || 'Empowered Official Emergency Export Freeze').trim(), updatedBy: actor.id, updatedAt: new Date().toISOString() };
        appendAudit(s, { action: s.freezes[scope].active ? 'EXPORT_FROZEN' : 'EXPORT_UNFROZEN', actorId: actor.id, actorRole: actor.role, regionScope: scope, resourceType: 'governance_freeze', resourceId: scope, summary: `Export freeze ${s.freezes[scope].active ? 'ON' : 'OFF'} for ${scope}` });
        return s.freezes[scope];
      });
      sseHub.broadcast('governance.freeze', freeze, scope);
      return sendJson(res, 200, { freeze });
    }

    if (method === 'POST' && pathname === '/api/radar/run') {
      const actor = requireAuth(state, req, 'radar:run');
      const body = await readJsonBody(req);
      const last = (state.radarRuns || [])[0];
      if (last && !body.forceOverride && Date.now() - new Date(last.generatedAt).getTime() < 24 * 3600 * 1000) {
        return sendJson(res, 429, { error: 'Export Posture Radar is rate-limited to one run per 24 hours', code: 'RADAR_COOLDOWN_ACTIVE', lastRunAt: last.generatedAt });
      }
      const run = store.mutate((s) => {
        const ov = buildExportOverview(s, actor);
        const now = new Date().toISOString();
        const payload = { runId: randomId('rad'), totalPrograms: ov.totalPrograms, programsPassed: ov.programsPassed, programsBlocked: ov.programsBlocked, totalExposureUsdCents: ov.totalExposureUsdCents, triggeredBy: actor.id, generatedAt: now };
        const signed = signCertificate(s, 'ITRD1', payload);
        const record = { ...payload, certificateToken: signed.token, kid: signed.kid };
        if (!Array.isArray(s.radarRuns)) s.radarRuns = [];
        s.radarRuns.unshift(record);
        s.radarRuns = s.radarRuns.slice(0, 50);
        appendAudit(s, { action: 'RADAR_EXECUTED', actorId: actor.id, actorRole: actor.role, regionScope: actor.regionScope, resourceType: 'radar', resourceId: record.runId, summary: `Executed signed Export Radar (${record.programsPassed}/${record.totalPrograms} PASS)` });
        return record;
      });
      return sendJson(res, 200, { radar: run });
    }

    if (method === 'POST' && pathname === '/api/keys/rotate') {
      const actor = requireAuth(state, req, 'keys:rotate');
      const rotated = store.mutate((s) => {
        const nextKey = rotateSigningKey(s, actor);
        appendAudit(s, { action: 'SIGNING_KEY_ROTATED', actorId: actor.id, actorRole: actor.role, regionScope: 'ALL', resourceType: 'jwks', resourceId: nextKey.kid, summary: `Rotated Ed25519 key to ${nextKey.kid}` });
        return { activeKid: nextKey.kid, jwks: getJwksDocument(s) };
      });
      return sendJson(res, 200, rotated);
    }

    // 10-Year AES-256-GCM Vault
    if (method === 'GET' && pathname === '/api/vault') {
      const actor = requireAuth(state, req, 'vault:read');
      const vault = ensureVaultKeys(state);
      return sendJson(res, 200, { activeKekId: vault.activeKekId, records: vault.records.filter((r) => canAccessDivision(actor, r.divisionScope)).map(sanitizeVaultMeta) });
    }

    if (method === 'POST' && pathname === '/api/vault') {
      const actor = requireAuth(state, req, 'vault:write');
      const body = await readJsonBody(req);
      let divisionScope = body.divisionScope || 'US_DEFENSE_AEROSPACE';
      if (body.programId && body.programId !== 'global') divisionScope = findProgram(state, body.programId).divisionScope;
      assertDivisionAccess(actor, divisionScope);
      const meta = store.mutate((s) => {
        const rec = storeVaultDocument(s, { ...body, divisionScope }, actor);
        appendAudit(s, { action: 'VAULT_STORED', actorId: actor.id, actorRole: actor.role, regionScope: divisionScope, resourceType: 'vault_document', resourceId: rec.id, summary: `Encrypted "${rec.title}" into ITAR AES-256-GCM vault` });
        return rec;
      });
      return sendJson(res, 201, { record: meta });
    }

    match = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'vault:decrypt');
      const recordId = decodeURIComponent(match[1]);
      const rawRec = ensureVaultKeys(state).records.find((r) => r.id === recordId);
      if (rawRec) assertDivisionAccess(actor, rawRec.divisionScope);
      const decrypted = decryptVaultDocument(state, recordId);
      store.mutate((s) => { appendAudit(s, { action: 'VAULT_DECRYPTED', actorId: actor.id, actorRole: actor.role, regionScope: decrypted.divisionScope, resourceType: 'vault_document', resourceId: decrypted.id, summary: `Decrypted "${decrypted.title}"` }); });
      return sendJson(res, 200, { document: decrypted });
    }

    if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
      const actor = requireAuth(state, req, 'vault:rotate');
      const rotated = store.mutate((s) => {
        const resRot = rotateVaultKek(s, actor);
        appendAudit(s, { action: 'VAULT_KEK_ROTATED', actorId: actor.id, actorRole: actor.role, regionScope: 'ALL', resourceType: 'vault', resourceId: resRot.newKekId, summary: `Rotated Vault KEK (${resRot.rewrapped} DEKs)` });
        return resRot;
      });
      return sendJson(res, 200, rotated);
    }

    match = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'vault:hold');
      const body = await readJsonBody(req);
      const meta = store.mutate((s) => setVaultLegalHold(s, decodeURIComponent(match[1]), body.legalHold, body.reason));
      return sendJson(res, 200, { record: meta });
    }

    match = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'vault:shred');
      const body = await readJsonBody(req);
      const meta = store.mutate((s) => shredVaultDocument(s, decodeURIComponent(match[1]), { overrideRetention: Boolean(body.overrideRetention) }));
      return sendJson(res, 200, { record: meta });
    }

    // Portal Invites Admin
    if (method === 'GET' && pathname === '/api/portal-invites') {
      const actor = requireAuth(state, req, 'portal:admin');
      return sendJson(res, 200, { invites: (state.portalInvites || []).filter((i) => canAccessDivision(actor, i.divisionScope)).map(({ pinHash, ...rest }) => rest) });
    }

    if (method === 'POST' && pathname === '/api/portal-invites') {
      const actor = requireAuth(state, req, 'portal:admin');
      const body = await readJsonBody(req);
      const program = findProgram(state, body.programId);
      assertDivisionAccess(actor, program.divisionScope);
      const created = store.mutate((s) => {
        const rec = {
          id: randomId('inv'),
          inviteCode: String(body.inviteCode || `DDTC-${randomId('I').slice(-6).toUpperCase()}`).toUpperCase(),
          programId: program.id,
          divisionScope: program.divisionScope,
          portalRole: String(body.portalRole || 'DDTC_BIS_INSPECTOR').toUpperCase(),
          organization: String(body.organization || 'Defense Prime Audit').trim(),
          pinHash: hashSecretPin(String(body.pin || '552200').trim()),
          status: 'ACTIVE',
          expiresAt: new Date(Date.now() + Number(body.ttlDays || 14) * 24 * 3600 * 1000).toISOString(),
          createdBy: actor.id,
          createdAt: new Date().toISOString(),
        };
        s.portalInvites.unshift(rec);
        const { pinHash, ...safe } = rec;
        return safe;
      });
      return sendJson(res, 201, { invite: created });
    }

    match = pathname.match(/^\/api\/portal-invites\/([^/]+)\/revoke$/);
    if (method === 'POST' && match) {
      requireAuth(state, req, 'portal:admin');
      const inviteId = decodeURIComponent(match[1]);
      const body = await readJsonBody(req);
      const revoked = store.mutate((s) => {
        const inv = (s.portalInvites || []).find((i) => i.id === inviteId);
        if (!inv) { const e = new Error('Invite not found'); e.status = 404; e.code = 'INVITE_NOT_FOUND'; throw e; }
        inv.status = 'REVOKED';
        if (body.jti) { if (!Array.isArray(s.revokedJtis)) s.revokedJtis = []; s.revokedJtis.push(String(body.jti)); }
        const { pinHash, ...safe } = inv;
        return safe;
      });
      return sendJson(res, 200, { invite: revoked });
    }

    // Webhooks
    if (method === 'GET' && pathname === '/api/webhooks') {
      requireAuth(state, req, 'webhooks:read');
      return sendJson(res, 200, { webhooks: state.webhooks || [], deliveries: state.webhookDeliveries || [] });
    }
    if (method === 'POST' && pathname === '/api/webhooks') {
      requireAuth(state, req, 'webhooks:write');
      const body = await readJsonBody(req);
      return sendJson(res, 201, { webhook: store.mutate((s) => createWebhook(s, body, webhookOpts)) });
    }
    match = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
    if (method === 'POST' && match) {
      requireAuth(state, req, 'webhooks:write');
      return sendJson(res, 200, { webhook: store.mutate((s) => rotateWebhookSecret(s, decodeURIComponent(match[1]))) });
    }
    match = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
    if (method === 'POST' && match) {
      requireAuth(state, req, 'webhooks:write');
      const delivery = await replayDelivery(state, decodeURIComponent(match[1]), webhookOpts);
      store.save();
      return sendJson(res, 200, { delivery });
    }

    // CSV Exports & Audit Log
    if (method === 'GET' && pathname === '/api/exports/enclaves.csv') {
      requireAuth(state, req, 'exports:read');
      return sendBuffer(res, 200, 'text/csv; charset=utf-8', exportEnclavesCsv(state, parsedUrl.searchParams.get('programId')), {
        'Content-Disposition': 'attachment; filename="itarforge-enclaves.csv"',
      });
    }
    if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
      requireAuth(state, req, 'exports:read');
      return sendBuffer(res, 200, 'text/csv; charset=utf-8', exportIncidentsCsv(state, parsedUrl.searchParams.get('programId')), {
        'Content-Disposition': 'attachment; filename="itarforge-incidents.csv"',
      });
    }
    if (method === 'GET' && pathname === '/api/audit-log') {
      requireAuth(state, req, 'audit:read');
      return sendJson(res, 200, { verification: verifyAuditChain(state.auditLog || []), entries: (state.auditLog || []).slice(-100).reverse() });
    }

    return sendJson(res, 404, { error: `Route ${method} ${pathname} not found`, code: 'NOT_FOUND' });
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      sendJson(res, err && err.status ? err.status : 500, { error: err.message || 'Internal Server Error', code: (err && err.code) || 'INTERNAL_ERROR' });
    });
  });

  return {
    server,
    store,
    sseHub,
    listen(port = Number(process.env.PORT || 3122), host = '127.0.0.1') {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => {
          const addr = server.address();
          resolve({ port: addr.port, host, url: `http://${host}:${addr.port}` });
        });
      });
    },
    close() {
      sseHub.closeAll();
      return new Promise((resolve) => {
        if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
        server.close(() => resolve());
      });
    },
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3122);
  createITARForgeServer({ allowLoopbackWebhooks: process.env.ALLOW_LOOPBACK_WEBHOOKS === '1' })
    .listen(port)
    .then(({ url }) => console.log(`ITARForge Command Studio listening at ${url}`));
}

module.exports = { createITARForgeServer };
