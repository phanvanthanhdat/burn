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
  canAccessPortRegion,
} = require('./security');
const {
  NON_WAIVABLE_CONTROLS,
  PORT_REGIONS,
  evaluateOtAsset,
  evaluateComplianceAudit,
  evaluateChangePatch,
  computeIncidentClocks,
} = require('./portsec-engine');
const {
  createTerminalWithControls,
  evaluateTerminalGate,
  buildFleetOverview,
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
  buildPortDossierBundle,
  exportPortDossierHtml,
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
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function sendBuffer(res, status, contentType, buf, extraHeaders = {}) {
  applySecurityHeaders(res);
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...extraHeaders,
  });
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
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') {
          reject(err);
          return;
        }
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
  if (!fs.existsSync(fullPath)) {
    sendJson(res, 404, { error: 'Asset not found', code: 'NOT_FOUND' });
    return;
  }
  const ext = path.extname(filename).toLowerCase();
  const content = fs.readFileSync(fullPath);
  sendBuffer(res, 200, MIME_TYPES[ext] || 'application/octet-stream', content);
}

function requireAuth(state, req, permission) {
  const apiKey = req.headers['x-api-key'] || '';
  const actor = authenticateActor(state, apiKey);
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

function assertRegionAccess(actor, portRegion) {
  if (!canAccessPortRegion(actor, portRegion)) {
    const err = new Error(`Actor region scope "${actor.regionScope}" cannot access port region "${portRegion}"`);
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

function createPortSecForgeServer(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'portsecforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  const webhookOpts = { allowLoopback: allowLoopbackWebhooks };

  function findTerminal(state, terminalId) {
    const terminal = (state.terminals || []).find((t) => t.id === terminalId);
    if (!terminal) {
      const err = new Error(`Port terminal "${terminalId}" not found`);
      err.status = 404;
      err.code = 'TERMINAL_NOT_FOUND';
      throw err;
    }
    return terminal;
  }

  async function handleRequest(req, res) {
    const parsedUrl = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = parsedUrl.pathname;
    const method = req.method.toUpperCase();
    const state = store.getState();

    // Public Static Assets & Discovery
    if (method === 'GET' && pathname === '/') return serveStaticFile(res, 'index.html');
    if (method === 'GET' && pathname === '/portal') return serveStaticFile(res, 'portal.html');
    if (method === 'GET' && pathname === '/styles.css') return serveStaticFile(res, 'styles.css');
    if (method === 'GET' && pathname === '/app.js') return serveStaticFile(res, 'app.js');
    if (method === 'GET' && pathname === '/portal.js') return serveStaticFile(res, 'portal.js');
    if (method === 'GET' && pathname === '/widget.js') return serveStaticFile(res, 'widget.js');

    if (method === 'GET' && pathname === '/health') {
      return sendJson(res, 200, {
        ok: true,
        product: 'PortSecForge',
        version: '1.0.0',
        standards: ['USCG MTSA 33 CFR 101 Subpart F', 'MARSEC Directive 105-4', 'ISPS Code', 'EU NIS2 Maritime'],
        ts: new Date().toISOString(),
      });
    }

    if (method === 'GET' && pathname === '/.well-known/jwks.json') {
      return sendJson(res, 200, getJwksDocument(state));
    }

    if (method === 'GET' && pathname === '/api/public/posture') {
      const overview = buildFleetOverview(state, { regionScope: 'ALL' });
      return sendJson(res, 200, {
        product: 'PortSecForge',
        totalTerminals: overview.totalTerminals,
        terminalsPassed: overview.terminalsPassed,
        terminalsBlocked: overview.terminalsBlocked,
        terminalsFrozen: overview.terminalsFrozen,
        totalOtAssets: overview.totalOtAssets,
        restrictedOemCranesCount: overview.restrictedOemCranesCount,
        generatedAt: new Date().toISOString(),
      });
    }

    // External Zero-Leakage Regulator / Crane-OEM Portal Auth
    if (method === 'POST' && pathname === '/api/portal/login') {
      const body = await readJsonBody(req);
      const inviteCode = String(body.inviteCode || '').trim().toUpperCase();
      const pin = String(body.pin || '').trim();
      const invite = (state.portalInvites || []).find(
        (i) => i.inviteCode.toUpperCase() === inviteCode && i.status === 'ACTIVE'
      );
      if (!invite || !verifySecretPin(pin, invite.pinHash)) {
        return sendJson(res, 401, { error: 'Invalid invite code or PIN', code: 'PORTAL_AUTH_FAILED' });
      }
      if (invite.expiresAt && new Date(invite.expiresAt).getTime() < Date.now()) {
        return sendJson(res, 401, { error: 'Portal invite expired', code: 'INVITE_EXPIRED' });
      }
      const signed = signPortalToken(state, {
        inviteId: invite.id,
        inviteCode: invite.inviteCode,
        terminalId: invite.terminalId,
        portalRole: invite.portalRole,
        organization: invite.organization,
      });
      store.mutate((s) => {
        appendAudit(s, {
          action: 'PORTAL_LOGIN',
          actorId: invite.id,
          actorRole: invite.portalRole,
          regionScope: invite.portRegion,
          resourceType: 'portal_invite',
          resourceId: invite.id,
          summary: `External portal session started for ${invite.organization}`,
        });
      });
      return sendJson(res, 200, {
        token: signed.token,
        jti: signed.payload.jti,
        expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
        portalRole: invite.portalRole,
        organization: invite.organization,
        terminalId: invite.terminalId,
      });
    }

    if (method === 'GET' && pathname === '/api/portal/dossier') {
      const token = req.headers['x-portal-token'] || '';
      const verified = verifyPortalToken(state, token);
      if (!verified.valid) {
        return sendJson(res, 401, { error: `Portal session invalid: ${verified.reason}`, code: 'PORTAL_UNAUTHORIZED' });
      }
      const bundle = buildPortDossierBundle(state, verified.payload.terminalId);
      return sendJson(res, 200, {
        portalRole: verified.payload.portalRole,
        organization: verified.payload.organization,
        terminal: {
          id: bundle.terminal.id,
          name: bundle.terminal.name,
          operatorName: bundle.terminal.operatorName,
          unLocode: bundle.terminal.unLocode,
          mtsaFacilityId: bundle.terminal.mtsaFacilityId,
          portRegion: bundle.terminal.portRegion,
          tier: bundle.terminal.tier,
          certificationStatus: bundle.terminal.certificationStatus,
          certificateToken: bundle.terminal.certificateToken,
        },
        gate: bundle.gate,
        otAssetsCount: bundle.otAssets.length,
        controlsPassed: bundle.gate.controlsPassed,
        controlsTotal: bundle.gate.controlsTotal,
        craneVendors: bundle.craneVendors.map((v) => ({
          id: v.id,
          vendorName: v.vendorName,
          equipmentScope: v.equipmentScope,
          restrictedOemFlag: v.restrictedOemFlag,
          marsec1054Mitigated: v.marsec1054Mitigated,
          approvalStatus: v.approvalStatus,
        })),
        auditChainValid: bundle.auditChainVerification.valid,
        jwks: bundle.jwks,
      });
    }

    if (method === 'POST' && pathname === '/api/portal/vendor-submission') {
      const token = req.headers['x-portal-token'] || '';
      const verified = verifyPortalToken(state, token);
      if (!verified.valid) {
        return sendJson(res, 401, { error: `Portal session invalid: ${verified.reason}`, code: 'PORTAL_UNAUTHORIZED' });
      }
      if (verified.payload.portalRole !== 'CRANE_TOS_OEM_VENDOR') {
        return sendJson(res, 403, { error: 'Only CRANE_TOS_OEM_VENDOR invites may submit equipment SBOMs', code: 'FORBIDDEN' });
      }
      const body = await readJsonBody(req);
      const terminal = findTerminal(state, verified.payload.terminalId);
      const vendor = store.mutate((s) => {
        const rec = {
          id: randomId('vnd'),
          terminalId: terminal.id,
          portRegion: terminal.portRegion,
          vendorName: String(body.vendorName || verified.payload.organization).trim(),
          equipmentScope: String(body.equipmentScope || 'STS Crane PLC & Telemetry Retrofit').trim(),
          restrictedOemFlag: Boolean(body.restrictedOemFlag),
          marsec1054Mitigated: Boolean(body.marsec1054Mitigated),
          sbomSha256: String(body.sbomSha256 || '').trim(),
          approvalStatus: 'PENDING_CYSO_REVIEW',
          certificateToken: null,
          submittedViaPortal: true,
          createdBy: verified.payload.inviteId,
          approvedBy: null,
          createdAt: new Date().toISOString(),
          approvedAt: null,
        };
        s.craneVendors.unshift(rec);
        appendAudit(s, {
          action: 'PORTAL_VENDOR_SUBMITTED',
          actorId: verified.payload.inviteId,
          actorRole: verified.payload.portalRole,
          regionScope: terminal.portRegion,
          resourceType: 'crane_vendor',
          resourceId: rec.id,
          summary: `External Crane/TOS OEM "${rec.vendorName}" submitted SBOM attestation for ${terminal.unLocode}`,
        });
        return rec;
      });
      sseHub.broadcast('vendor.submitted', { vendorId: vendor.id, terminalId: terminal.id }, terminal.portRegion);
      await emitWebhookEvent(state, 'vendor.submitted', { vendorId: vendor.id, terminalId: terminal.id }, webhookOpts);
      store.save();
      return sendJson(res, 201, { vendor });
    }

    // Real-Time Server-Sent Events (SSE)
    if (method === 'GET' && pathname === '/api/events') {
      const apiKey = req.headers['x-api-key'] || parsedUrl.searchParams.get('apiKey') || '';
      const actor = authenticateActor(state, apiKey);
      if (!actor) {
        return sendJson(res, 401, { error: 'Valid X-API-Key required for SSE stream', code: 'UNAUTHORIZED' });
      }
      applySecurityHeaders(res);
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache',
        Connection: 'keep-alive',
      });
      sseHub.addClient(res, actor);
      return;
    }

    // Overview
    if (method === 'GET' && pathname === '/api/overview') {
      const actor = requireAuth(state, req, 'overview:read');
      return sendJson(res, 200, buildFleetOverview(state, actor));
    }

    // Terminals CRUD & Gate & Certification & Dossiers
    if (method === 'GET' && pathname === '/api/terminals') {
      const actor = requireAuth(state, req, 'terminals:read');
      const items = (state.terminals || [])
        .filter((t) => canAccessPortRegion(actor, t.portRegion))
        .map((t) => ({ ...t, gate: evaluateTerminalGate(state, t.id) }));
      return sendJson(res, 200, { terminals: items });
    }

    if (method === 'POST' && pathname === '/api/terminals') {
      const actor = requireAuth(state, req, 'terminals:write');
      const body = await readJsonBody(req);
      if (body.portRegion) assertRegionAccess(actor, body.portRegion);
      const terminal = store.mutate((s) => {
        const created = createTerminalWithControls(s, body, actor);
        assertRegionAccess(actor, created.portRegion);
        appendAudit(s, {
          action: 'TERMINAL_REGISTERED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: created.portRegion,
          resourceType: 'terminal',
          resourceId: created.id,
          summary: `Registered port terminal ${created.name} (${created.unLocode} / ${created.mtsaFacilityId})`,
        });
        return created;
      });
      sseHub.broadcast('terminal.registered', { terminalId: terminal.id, unLocode: terminal.unLocode }, terminal.portRegion);
      await emitWebhookEvent(state, 'terminal.registered', { terminalId: terminal.id, unLocode: terminal.unLocode }, webhookOpts);
      store.save();
      return sendJson(res, 201, { terminal, gate: evaluateTerminalGate(state, terminal.id) });
    }

    let match = pathname.match(/^\/api\/terminals\/([^/]+)\/gate$/);
    if (method === 'GET' && match) {
      const actor = requireAuth(state, req, 'terminals:read');
      const terminal = findTerminal(state, decodeURIComponent(match[1]));
      assertRegionAccess(actor, terminal.portRegion);
      return sendJson(res, 200, evaluateTerminalGate(state, terminal.id));
    }

    match = pathname.match(/^\/api\/terminals\/([^/]+)\/certify$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'terminals:certify');
      const terminal = findTerminal(state, decodeURIComponent(match[1]));
      assertRegionAccess(actor, terminal.portRegion);
      const body = await readJsonBody(req);
      const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
        'MTSA_NIS2_TERMINAL_CERTIFIED',
      ]);
      const gate = evaluateTerminalGate(state, terminal.id);
      if (gate.decision !== 'PASS') {
        return sendJson(res, 409, {
          error: `Terminal "${terminal.name}" cannot be certified while gate is ${gate.decision}`,
          code: 'TERMINAL_GATE_NOT_PASSED',
          gate,
        });
      }
      const result = store.mutate((s) => {
        const target = findTerminal(s, terminal.id);
        const signed = signCertificate(s, 'PSTM1', {
          terminalId: target.id,
          unLocode: target.unLocode,
          mtsaFacilityId: target.mtsaFacilityId,
          tier: target.tier,
          decision: 'PASS',
          esig,
        });
        target.certificationStatus = 'CERTIFIED';
        target.certificateToken = signed.token;
        target.certifiedAt = esig.signedAt;
        target.certifiedBy = actor.id;
        target.updatedAt = esig.signedAt;
        appendAudit(s, {
          action: 'TERMINAL_CERTIFIED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: target.portRegion,
          resourceType: 'terminal',
          resourceId: target.id,
          summary: `Certified port terminal ${target.name} (${target.unLocode}) with Ed25519 PSTM1`,
        });
        return { terminal: target, certificateToken: signed.token, kid: signed.kid, esig };
      });
      sseHub.broadcast('terminal.certified', { terminalId: terminal.id }, terminal.portRegion);
      await emitWebhookEvent(state, 'terminal.certified', { terminalId: terminal.id, certificateToken: result.certificateToken }, webhookOpts);
      store.save();
      return sendJson(res, 200, result);
    }

    match = pathname.match(/^\/api\/terminals\/([^/]+)\/dossier$/);
    if (method === 'GET' && match) {
      const actor = requireAuth(state, req, 'exports:read');
      const terminal = findTerminal(state, decodeURIComponent(match[1]));
      assertRegionAccess(actor, terminal.portRegion);
      return sendJson(res, 200, buildPortDossierBundle(state, terminal.id));
    }

    match = pathname.match(/^\/api\/terminals\/([^/]+)\/dossier\.html$/);
    if (method === 'GET' && match) {
      const actor = requireAuth(state, req, 'exports:read');
      const terminal = findTerminal(state, decodeURIComponent(match[1]));
      assertRegionAccess(actor, terminal.portRegion);
      const html = exportPortDossierHtml(state, terminal.id);
      return sendBuffer(res, 200, 'text/html; charset=utf-8', Buffer.from(html, 'utf8'));
    }

    // Controls
    if (method === 'GET' && pathname === '/api/controls') {
      const actor = requireAuth(state, req, 'controls:read');
      const terminalId = parsedUrl.searchParams.get('terminalId');
      const allowedTerminalIds = new Set(
        (state.terminals || [])
          .filter((t) => canAccessPortRegion(actor, t.portRegion))
          .map((t) => t.id)
      );
      const controls = (state.controls || []).filter(
        (c) => allowedTerminalIds.has(c.terminalId) && (!terminalId || c.terminalId === terminalId)
      );
      return sendJson(res, 200, { controls });
    }

    match = pathname.match(/^\/api\/controls\/([^/]+)$/);
    if (method === 'PATCH' && match) {
      const actor = requireAuth(state, req, 'controls:write');
      const controlId = decodeURIComponent(match[1]);
      const body = await readJsonBody(req);
      const updated = store.mutate((s) => {
        const ctrl = (s.controls || []).find((c) => c.id === controlId);
        if (!ctrl) {
          const err = new Error(`Control "${controlId}" not found`);
          err.status = 404;
          err.code = 'CONTROL_NOT_FOUND';
          throw err;
        }
        const terminal = findTerminal(s, ctrl.terminalId);
        assertRegionAccess(actor, terminal.portRegion);
        const nextStatus = String(body.status || ctrl.status).toUpperCase();
        if (!['OPEN', 'IN_PROGRESS', 'PASSED'].includes(nextStatus)) {
          const err = new Error(`Invalid control status "${nextStatus}"`);
          err.status = 400;
          err.code = 'INVALID_CONTROL_STATUS';
          throw err;
        }
        ctrl.status = nextStatus;
        if (body.evidenceNote !== undefined) ctrl.evidenceNote = String(body.evidenceNote);
        ctrl.updatedBy = actor.id;
        ctrl.updatedAt = new Date().toISOString();
        appendAudit(s, {
          action: 'CONTROL_UPDATED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: terminal.portRegion,
          resourceType: 'control',
          resourceId: ctrl.id,
          summary: `Control ${ctrl.code} set to ${ctrl.status}`,
        });
        return ctrl;
      });
      return sendJson(res, 200, { control: updated });
    }

    // OT Assets (STS Cranes, RTG, TOS, Gate OCR)
    if (method === 'GET' && pathname === '/api/ot-assets') {
      const actor = requireAuth(state, req, 'assets:read');
      const terminalId = parsedUrl.searchParams.get('terminalId');
      const items = (state.otAssets || [])
        .filter((a) => canAccessPortRegion(actor, a.portRegion) && (!terminalId || a.terminalId === terminalId))
        .map((a) => ({ ...a, evaluation: evaluateOtAsset(a) }));
      return sendJson(res, 200, { otAssets: items });
    }

    if (method === 'POST' && pathname === '/api/ot-assets') {
      const actor = requireAuth(state, req, 'assets:write');
      const body = await readJsonBody(req);
      const terminal = findTerminal(state, body.terminalId);
      assertRegionAccess(actor, terminal.portRegion);
      const created = store.mutate((s) => {
        const rec = {
          id: randomId('ast'),
          terminalId: terminal.id,
          portRegion: terminal.portRegion,
          name: String(body.name || 'STS Crane / TOS OT Asset').trim(),
          assetClass: String(body.assetClass || 'STS_CRANE_PLC').toUpperCase(),
          vendorName: String(body.vendorName || 'Port OT Vendor').trim(),
          restrictedOemCrane: Boolean(body.restrictedOemCrane),
          externalModemDisabled: Boolean(body.externalModemDisabled),
          remoteOemAccessAirGapped: Boolean(body.remoteOemAccessAirGapped),
          itOtDmzSegmented: Boolean(body.itOtDmzSegmented),
          mfaEnforced: Boolean(body.mfaEnforced),
          defaultVendorCredsRemoved: Boolean(body.defaultVendorCredsRemoved),
          physicalEmergencyStopIsolated:
            body.physicalEmergencyStopIsolated !== undefined ? Boolean(body.physicalEmergencyStopIsolated) : true,
          signedFirmwareSha256: String(body.signedFirmwareSha256 || '').trim(),
          approvalStatus: 'PENDING_REVIEW',
          certificateToken: null,
          createdBy: actor.id,
          approvedBy: null,
          createdAt: new Date().toISOString(),
          approvedAt: null,
        };
        s.otAssets.unshift(rec);
        appendAudit(s, {
          action: 'OT_ASSET_REGISTERED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: terminal.portRegion,
          resourceType: 'ot_asset',
          resourceId: rec.id,
          summary: `Registered OT asset "${rec.name}" (${rec.assetClass})`,
        });
        return rec;
      });
      return sendJson(res, 201, { otAsset: created, evaluation: evaluateOtAsset(created) });
    }

    match = pathname.match(/^\/api\/ot-assets\/([^/]+)\/approve$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'assets:approve');
      const assetId = decodeURIComponent(match[1]);
      const body = await readJsonBody(req);
      const existing = (state.otAssets || []).find((a) => a.id === assetId);
      if (!existing) {
        return sendJson(res, 404, { error: `OT asset "${assetId}" not found`, code: 'ASSET_NOT_FOUND' });
      }
      assertRegionAccess(actor, existing.portRegion);
      assertDualControl(existing.createdBy, actor);
      const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
        'CRANE_TOS_OT_ASSET_APPROVED',
      ]);

      // Atomic pre-mutation candidate validation
      const candidate = {
        ...existing,
        externalModemDisabled:
          body.externalModemDisabled !== undefined ? Boolean(body.externalModemDisabled) : existing.externalModemDisabled,
        remoteOemAccessAirGapped:
          body.remoteOemAccessAirGapped !== undefined
            ? Boolean(body.remoteOemAccessAirGapped)
            : existing.remoteOemAccessAirGapped,
        itOtDmzSegmented:
          body.itOtDmzSegmented !== undefined ? Boolean(body.itOtDmzSegmented) : existing.itOtDmzSegmented,
        mfaEnforced: body.mfaEnforced !== undefined ? Boolean(body.mfaEnforced) : existing.mfaEnforced,
        defaultVendorCredsRemoved:
          body.defaultVendorCredsRemoved !== undefined
            ? Boolean(body.defaultVendorCredsRemoved)
            : existing.defaultVendorCredsRemoved,
        physicalEmergencyStopIsolated:
          body.physicalEmergencyStopIsolated !== undefined
            ? Boolean(body.physicalEmergencyStopIsolated)
            : existing.physicalEmergencyStopIsolated,
        signedFirmwareSha256:
          body.signedFirmwareSha256 !== undefined
            ? String(body.signedFirmwareSha256).trim()
            : existing.signedFirmwareSha256,
      };
      const evaluation = evaluateOtAsset(candidate);
      if (!evaluation.compliant) {
        return sendJson(res, 409, {
          error: 'OT asset failed MARSEC 105-4 / 33 CFR §101.650 security clearance',
          code: 'OT_ASSET_NON_COMPLIANT',
          issues: evaluation.issues,
        });
      }

      const approved = store.mutate((s) => {
        const target = s.otAssets.find((a) => a.id === assetId);
        Object.assign(target, candidate);
        const signed = signCertificate(s, 'PSAS1', {
          assetId: target.id,
          terminalId: target.terminalId,
          assetClass: target.assetClass,
          signedFirmwareSha256: target.signedFirmwareSha256,
          esig,
        });
        target.approvalStatus = 'APPROVED';
        target.certificateToken = signed.token;
        target.approvedBy = actor.id;
        target.approvedAt = esig.signedAt;
        appendAudit(s, {
          action: 'OT_ASSET_APPROVED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: target.portRegion,
          resourceType: 'ot_asset',
          resourceId: target.id,
          summary: `Approved OT asset "${target.name}" with Ed25519 PSAS1`,
        });
        return { otAsset: target, certificateToken: signed.token, kid: signed.kid, esig };
      });
      sseHub.broadcast('asset.approved', { assetId, terminalId: existing.terminalId }, existing.portRegion);
      return sendJson(res, 200, approved);
    }

    // MTSA Assessments & Semi-Annual Cyber Drills (Audits)
    if (method === 'GET' && pathname === '/api/audits') {
      const actor = requireAuth(state, req, 'audits:read');
      const items = (state.complianceAudits || [])
        .filter((a) => canAccessPortRegion(actor, a.portRegion))
        .map((a) => ({ ...a, evaluation: evaluateComplianceAudit(a) }));
      return sendJson(res, 200, { audits: items });
    }

    if (method === 'POST' && pathname === '/api/audits') {
      const actor = requireAuth(state, req, 'audits:write');
      const body = await readJsonBody(req);
      const terminal = findTerminal(state, body.terminalId);
      assertRegionAccess(actor, terminal.portRegion);
      const created = store.mutate((s) => {
        const rec = {
          id: randomId('aud'),
          terminalId: terminal.id,
          portRegion: terminal.portRegion,
          stage: String(body.stage || 'SEMI_ANNUAL_MTSA_ASSESSMENT').toUpperCase(),
          title: String(body.title || '33 CFR §101.650 Cybersecurity Assessment & Cyber Drill').trim(),
          cysoDesignated: Boolean(body.cysoDesignated),
          networkDiagramCurrent: Boolean(body.networkDiagramCurrent),
          kevPatchedWithin14Days: Boolean(body.kevPatchedWithin14Days),
          offlineImmutableBackupVerified: Boolean(body.offlineImmutableBackupVerified),
          daysSinceLastCyberDrill: Number(body.daysSinceLastCyberDrill ?? 999),
          unmitigatedCriticalCotpFindings: Number(body.unmitigatedCriticalCotpFindings ?? 0),
          goldenTosRecoverySha256: String(body.goldenTosRecoverySha256 || '').trim(),
          approvalStatus: 'PENDING_REVIEW',
          certificateToken: null,
          createdBy: actor.id,
          approvedBy: null,
          createdAt: new Date().toISOString(),
          approvedAt: null,
        };
        s.complianceAudits.unshift(rec);
        appendAudit(s, {
          action: 'AUDIT_SUBMITTED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: terminal.portRegion,
          resourceType: 'compliance_audit',
          resourceId: rec.id,
          summary: `Submitted MTSA assessment/drill "${rec.title}"`,
        });
        return rec;
      });
      return sendJson(res, 201, { audit: created, evaluation: evaluateComplianceAudit(created) });
    }

    match = pathname.match(/^\/api\/audits\/([^/]+)\/approve$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'audits:approve');
      const auditId = decodeURIComponent(match[1]);
      const body = await readJsonBody(req);
      const existing = (state.complianceAudits || []).find((a) => a.id === auditId);
      if (!existing) {
        return sendJson(res, 404, { error: `Audit "${auditId}" not found`, code: 'AUDIT_NOT_FOUND' });
      }
      assertRegionAccess(actor, existing.portRegion);
      assertDualControl(existing.createdBy, actor);
      const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
        'MTSA_ASSESSMENT_DRILL_APPROVED',
      ]);

      // Atomic pre-mutation candidate validation
      const candidate = {
        ...existing,
        cysoDesignated: body.cysoDesignated !== undefined ? Boolean(body.cysoDesignated) : existing.cysoDesignated,
        networkDiagramCurrent:
          body.networkDiagramCurrent !== undefined ? Boolean(body.networkDiagramCurrent) : existing.networkDiagramCurrent,
        kevPatchedWithin14Days:
          body.kevPatchedWithin14Days !== undefined ? Boolean(body.kevPatchedWithin14Days) : existing.kevPatchedWithin14Days,
        offlineImmutableBackupVerified:
          body.offlineImmutableBackupVerified !== undefined
            ? Boolean(body.offlineImmutableBackupVerified)
            : existing.offlineImmutableBackupVerified,
        daysSinceLastCyberDrill:
          body.daysSinceLastCyberDrill !== undefined
            ? Number(body.daysSinceLastCyberDrill)
            : existing.daysSinceLastCyberDrill,
        unmitigatedCriticalCotpFindings:
          body.unmitigatedCriticalCotpFindings !== undefined
            ? Number(body.unmitigatedCriticalCotpFindings)
            : existing.unmitigatedCriticalCotpFindings,
        goldenTosRecoverySha256:
          body.goldenTosRecoverySha256 !== undefined
            ? String(body.goldenTosRecoverySha256).trim()
            : existing.goldenTosRecoverySha256,
      };
      const evaluation = evaluateComplianceAudit(candidate);
      if (!evaluation.compliant) {
        return sendJson(res, 409, {
          error: 'MTSA assessment / cyber drill record failed compliance checks',
          code: 'AUDIT_NON_COMPLIANT',
          issues: evaluation.issues,
        });
      }

      const approved = store.mutate((s) => {
        const target = s.complianceAudits.find((a) => a.id === auditId);
        Object.assign(target, candidate);
        const signed = signCertificate(s, 'PSAU1', {
          auditId: target.id,
          terminalId: target.terminalId,
          stage: target.stage,
          daysSinceLastCyberDrill: target.daysSinceLastCyberDrill,
          esig,
        });
        target.approvalStatus = 'APPROVED';
        target.certificateToken = signed.token;
        target.approvedBy = actor.id;
        target.approvedAt = esig.signedAt;
        appendAudit(s, {
          action: 'AUDIT_APPROVED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: target.portRegion,
          resourceType: 'compliance_audit',
          resourceId: target.id,
          summary: `Approved MTSA audit "${target.title}" with Ed25519 PSAU1`,
        });
        return { audit: target, certificateToken: signed.token, kid: signed.kid, esig };
      });
      return sendJson(res, 200, approved);
    }

    // TOS / Crane Firmware Changes & 14-Day CISA KEV Patches
    if (method === 'GET' && pathname === '/api/change-patches') {
      const actor = requireAuth(state, req, 'changes:read');
      const items = (state.changePatchItems || [])
        .filter((c) => canAccessPortRegion(actor, c.portRegion))
        .map((c) => ({ ...c, evaluation: evaluateChangePatch(c) }));
      return sendJson(res, 200, { changePatches: items });
    }

    if (method === 'POST' && pathname === '/api/change-patches') {
      const actor = requireAuth(state, req, 'changes:write');
      const body = await readJsonBody(req);
      const terminal = findTerminal(state, body.terminalId);
      assertRegionAccess(actor, terminal.portRegion);
      const created = store.mutate((s) => {
        const rec = {
          id: randomId('chg'),
          terminalId: terminal.id,
          portRegion: terminal.portRegion,
          changeType: String(body.changeType || 'CISA_KEV_PATCH').toUpperCase(),
          title: String(body.title || 'TOS / Crane PLC Change Window').trim(),
          cveId: String(body.cveId || 'N/A').trim(),
          severity: String(body.severity || 'HIGH').toUpperCase(),
          patchAgeDays: Number(body.patchAgeDays || 0),
          cysoAuthorized: Boolean(body.cysoAuthorized),
          cotpChangeTicketValid: Boolean(body.cotpChangeTicketValid),
          mfaJumpHostRecorded: Boolean(body.mfaJumpHostRecorded),
          plcRollbackPlanVerified: Boolean(body.plcRollbackPlanVerified),
          compensatingControlDocumented: Boolean(body.compensatingControlDocumented),
          sampleContainerBic: body.sampleContainerBic ? String(body.sampleContainerBic).trim() : '',
          approvalStatus: 'PENDING_REVIEW',
          certificateToken: null,
          createdBy: actor.id,
          approvedBy: null,
          createdAt: new Date().toISOString(),
          approvedAt: null,
        };
        s.changePatchItems.unshift(rec);
        appendAudit(s, {
          action: 'CHANGE_PATCH_CREATED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: terminal.portRegion,
          resourceType: 'change_patch',
          resourceId: rec.id,
          summary: `Logged ${rec.changeType} "${rec.title}"`,
        });
        return rec;
      });
      return sendJson(res, 201, { changePatch: created, evaluation: evaluateChangePatch(created) });
    }

    match = pathname.match(/^\/api\/change-patches\/([^/]+)\/approve$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'changes:approve');
      const changeId = decodeURIComponent(match[1]);
      const body = await readJsonBody(req);
      const existing = (state.changePatchItems || []).find((c) => c.id === changeId);
      if (!existing) {
        return sendJson(res, 404, { error: `Change/patch "${changeId}" not found`, code: 'CHANGE_NOT_FOUND' });
      }
      assertRegionAccess(actor, existing.portRegion);
      assertDualControl(existing.createdBy, actor);
      const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
        'TOS_CRANE_CHANGE_KEV_APPROVED',
      ]);

      // Atomic pre-mutation candidate validation
      const candidate = {
        ...existing,
        cysoAuthorized: body.cysoAuthorized !== undefined ? Boolean(body.cysoAuthorized) : existing.cysoAuthorized,
        cotpChangeTicketValid:
          body.cotpChangeTicketValid !== undefined ? Boolean(body.cotpChangeTicketValid) : existing.cotpChangeTicketValid,
        mfaJumpHostRecorded:
          body.mfaJumpHostRecorded !== undefined ? Boolean(body.mfaJumpHostRecorded) : existing.mfaJumpHostRecorded,
        plcRollbackPlanVerified:
          body.plcRollbackPlanVerified !== undefined
            ? Boolean(body.plcRollbackPlanVerified)
            : existing.plcRollbackPlanVerified,
        compensatingControlDocumented:
          body.compensatingControlDocumented !== undefined
            ? Boolean(body.compensatingControlDocumented)
            : existing.compensatingControlDocumented,
        patchAgeDays: body.patchAgeDays !== undefined ? Number(body.patchAgeDays) : existing.patchAgeDays,
        sampleContainerBic:
          body.sampleContainerBic !== undefined ? String(body.sampleContainerBic).trim() : existing.sampleContainerBic,
      };
      const evaluation = evaluateChangePatch(candidate);
      if (!evaluation.compliant) {
        return sendJson(res, 409, {
          error: 'Change/KEV patch failed 14-day MTSA SLA or TOS container verification',
          code: 'CHANGE_PATCH_NON_COMPLIANT',
          issues: evaluation.issues,
        });
      }

      const approved = store.mutate((s) => {
        const target = s.changePatchItems.find((c) => c.id === changeId);
        Object.assign(target, candidate);
        const signed = signCertificate(s, 'PSCH1', {
          changeId: target.id,
          terminalId: target.terminalId,
          changeType: target.changeType,
          cveId: target.cveId,
          esig,
        });
        target.approvalStatus = 'APPROVED';
        target.certificateToken = signed.token;
        target.approvedBy = actor.id;
        target.approvedAt = esig.signedAt;
        appendAudit(s, {
          action: 'CHANGE_PATCH_APPROVED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: target.portRegion,
          resourceType: 'change_patch',
          resourceId: target.id,
          summary: `Approved change/KEV patch "${target.title}" with Ed25519 PSCH1`,
        });
        return { changePatch: target, certificateToken: signed.token, kid: signed.kid, esig };
      });
      return sendJson(res, 200, approved);
    }

    // Immediate NRC / 24h CISA CIRCIA & EU NIS2 Port Cyber Incidents
    if (method === 'GET' && pathname === '/api/incidents') {
      const actor = requireAuth(state, req, 'incidents:read');
      const items = (state.incidents || [])
        .filter((i) => canAccessPortRegion(actor, i.portRegion))
        .map((i) => ({ ...i, clocks: computeIncidentClocks(i) }));
      return sendJson(res, 200, { incidents: items });
    }

    if (method === 'POST' && pathname === '/api/incidents') {
      const actor = requireAuth(state, req, 'incidents:write');
      const body = await readJsonBody(req);
      const terminal = findTerminal(state, body.terminalId);
      assertRegionAccess(actor, terminal.portRegion);
      const created = store.mutate((s) => {
        const now = new Date().toISOString();
        const rec = {
          id: randomId('inc'),
          terminalId: terminal.id,
          portRegion: terminal.portRegion,
          category: String(body.category || 'TOS_RANSOMWARE_OR_CRANE_OT').toUpperCase(),
          severity: String(body.severity || 'HIGH').toUpperCase(),
          title: String(body.title || 'Reportable Maritime Cyber Incident').trim(),
          marsecLevel: String(body.marsecLevel || 'MARSEC_2').toUpperCase(),
          berthOperationsSafe: Boolean(body.berthOperationsSafe),
          cotpNotified: Boolean(body.cotpNotified),
          detectedAt: body.detectedAt || now,
          nrcNotifiedAt: body.nrcNotifiedAt || null,
          cisaNis2NotifiedAt: body.cisaNis2NotifiedAt || null,
          fullReportSubmittedAt: body.fullReportSubmittedAt || null,
          status: 'OPEN',
          certificateToken: null,
          createdBy: actor.id,
          closedBy: null,
          createdAt: now,
          closedAt: null,
        };
        s.incidents.unshift(rec);
        appendAudit(s, {
          action: 'INCIDENT_REPORTED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: terminal.portRegion,
          resourceType: 'incident',
          resourceId: rec.id,
          summary: `Logged ${rec.severity} maritime cyber incident "${rec.title}"`,
        });
        return rec;
      });
      sseHub.broadcast('incident.reported', { incidentId: created.id, terminalId: terminal.id }, terminal.portRegion);
      await emitWebhookEvent(state, 'incident.reported', { incidentId: created.id, terminalId: terminal.id }, webhookOpts);
      store.save();
      return sendJson(res, 201, { incident: created, clocks: computeIncidentClocks(created) });
    }

    match = pathname.match(/^\/api\/incidents\/([^/]+)\/notify$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'incidents:write');
      const incidentId = decodeURIComponent(match[1]);
      const body = await readJsonBody(req);
      const updated = store.mutate((s) => {
        const inc = (s.incidents || []).find((i) => i.id === incidentId);
        if (!inc) {
          const err = new Error(`Incident "${incidentId}" not found`);
          err.status = 404;
          err.code = 'INCIDENT_NOT_FOUND';
          throw err;
        }
        assertRegionAccess(actor, inc.portRegion);
        const now = new Date().toISOString();
        const channel = String(body.channel || 'NRC_IMMEDIATE').toUpperCase();
        if (channel === 'NRC_IMMEDIATE') {
          inc.nrcNotifiedAt = now;
          inc.cotpNotified = true;
        } else if (channel === 'CISA_NIS2_24H') {
          inc.cisaNis2NotifiedAt = now;
        } else if (channel === 'FULL_72H') {
          inc.fullReportSubmittedAt = now;
        } else {
          const err = new Error(`Unknown statutory channel "${channel}"`);
          err.status = 400;
          err.code = 'INVALID_NOTIFICATION_CHANNEL';
          throw err;
        }
        appendAudit(s, {
          action: 'INCIDENT_REGULATOR_NOTIFIED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: inc.portRegion,
          resourceType: 'incident',
          resourceId: inc.id,
          summary: `Submitted ${channel} filing for incident ${inc.id}`,
        });
        return inc;
      });
      return sendJson(res, 200, { incident: updated, clocks: computeIncidentClocks(updated) });
    }

    match = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'incidents:close');
      const incidentId = decodeURIComponent(match[1]);
      const body = await readJsonBody(req);
      const existing = (state.incidents || []).find((i) => i.id === incidentId);
      if (!existing) {
        return sendJson(res, 404, { error: `Incident "${incidentId}" not found`, code: 'INCIDENT_NOT_FOUND' });
      }
      assertRegionAccess(actor, existing.portRegion);
      assertDualControl(existing.createdBy, actor);
      const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
        'NRC_CISA_PORT_INCIDENT_CLOSED',
      ]);
      if (!existing.nrcNotifiedAt && !body.nrcNotifiedAt) {
        return sendJson(res, 409, {
          error: 'Cannot close reportable maritime cyber incident before USCG NRC notification is recorded',
          code: 'NRC_NOTIFICATION_REQUIRED',
        });
      }
      const closed = store.mutate((s) => {
        const target = s.incidents.find((i) => i.id === incidentId);
        if (!target.nrcNotifiedAt && body.nrcNotifiedAt) target.nrcNotifiedAt = body.nrcNotifiedAt;
        if (!target.cisaNis2NotifiedAt) target.cisaNis2NotifiedAt = esig.signedAt;
        target.berthOperationsSafe = true;
        target.cotpNotified = true;
        target.status = 'CLOSED';
        target.resolutionNotes = String(body.resolutionNotes || 'Verified clean OT recovery and berth safety').trim();
        const signed = signCertificate(s, 'PSIN1', {
          incidentId: target.id,
          terminalId: target.terminalId,
          severity: target.severity,
          nrcNotifiedAt: target.nrcNotifiedAt,
          esig,
        });
        target.certificateToken = signed.token;
        target.closedBy = actor.id;
        target.closedAt = esig.signedAt;
        appendAudit(s, {
          action: 'INCIDENT_CLOSED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: target.portRegion,
          resourceType: 'incident',
          resourceId: target.id,
          summary: `Closed maritime cyber incident "${target.title}" with Ed25519 PSIN1`,
        });
        return { incident: target, certificateToken: signed.token, kid: signed.kid, esig };
      });
      return sendJson(res, 200, closed);
    }

    // Crane / TOS Vendors
    if (method === 'GET' && pathname === '/api/crane-vendors') {
      const actor = requireAuth(state, req, 'vendors:read');
      const items = (state.craneVendors || []).filter((v) => canAccessPortRegion(actor, v.portRegion));
      return sendJson(res, 200, { craneVendors: items });
    }

    if (method === 'POST' && pathname === '/api/crane-vendors') {
      const actor = requireAuth(state, req, 'vendors:write');
      const body = await readJsonBody(req);
      const terminal = findTerminal(state, body.terminalId);
      assertRegionAccess(actor, terminal.portRegion);
      const created = store.mutate((s) => {
        const rec = {
          id: randomId('vnd'),
          terminalId: terminal.id,
          portRegion: terminal.portRegion,
          vendorName: String(body.vendorName || 'Crane / TOS OEM Vendor').trim(),
          equipmentScope: String(body.equipmentScope || 'STS Crane / TOS Control Software').trim(),
          restrictedOemFlag: Boolean(body.restrictedOemFlag),
          marsec1054Mitigated: Boolean(body.marsec1054Mitigated),
          sbomSha256: String(body.sbomSha256 || '').trim(),
          approvalStatus: 'PENDING_CYSO_REVIEW',
          certificateToken: null,
          createdBy: actor.id,
          approvedBy: null,
          createdAt: new Date().toISOString(),
          approvedAt: null,
        };
        s.craneVendors.unshift(rec);
        appendAudit(s, {
          action: 'VENDOR_REGISTERED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: terminal.portRegion,
          resourceType: 'crane_vendor',
          resourceId: rec.id,
          summary: `Registered Crane/TOS vendor "${rec.vendorName}"`,
        });
        return rec;
      });
      return sendJson(res, 201, { craneVendor: created });
    }

    match = pathname.match(/^\/api\/crane-vendors\/([^/]+)\/approve$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'vendors:approve');
      const vendorId = decodeURIComponent(match[1]);
      const body = await readJsonBody(req);
      const existing = (state.craneVendors || []).find((v) => v.id === vendorId);
      if (!existing) {
        return sendJson(res, 404, { error: `Crane vendor "${vendorId}" not found`, code: 'VENDOR_NOT_FOUND' });
      }
      assertRegionAccess(actor, existing.portRegion);
      assertDualControl(existing.createdBy, actor);
      const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
        'CRANE_TOS_VENDOR_SBOM_APPROVED',
      ]);
      const nextMitigated =
        body.marsec1054Mitigated !== undefined ? Boolean(body.marsec1054Mitigated) : existing.marsec1054Mitigated;
      if (existing.restrictedOemFlag && !nextMitigated) {
        return sendJson(res, 409, {
          error: 'Restricted Crane OEM cannot be approved without MARSEC Directive 105-4 telemetry mitigation',
          code: 'MARSEC_105_4_MITIGATION_REQUIRED',
        });
      }
      const approved = store.mutate((s) => {
        const target = s.craneVendors.find((v) => v.id === vendorId);
        target.marsec1054Mitigated = nextMitigated;
        const signed = signCertificate(s, 'PSVN1', {
          vendorId: target.id,
          terminalId: target.terminalId,
          vendorName: target.vendorName,
          restrictedOemFlag: target.restrictedOemFlag,
          marsec1054Mitigated: target.marsec1054Mitigated,
          esig,
        });
        target.approvalStatus = 'APPROVED';
        target.certificateToken = signed.token;
        target.approvedBy = actor.id;
        target.approvedAt = esig.signedAt;
        appendAudit(s, {
          action: 'VENDOR_APPROVED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: target.portRegion,
          resourceType: 'crane_vendor',
          resourceId: target.id,
          summary: `Approved Crane/TOS vendor "${target.vendorName}" with Ed25519 PSVN1`,
        });
        return { craneVendor: target, certificateToken: signed.token, kid: signed.kid, esig };
      });
      return sendJson(res, 200, approved);
    }

    // Compensating Control Waivers (with Non-Waivable Statutory Control Guard)
    if (method === 'GET' && pathname === '/api/waivers') {
      const actor = requireAuth(state, req, 'waivers:read');
      const items = (state.waivers || []).filter((w) => canAccessPortRegion(actor, w.portRegion));
      return sendJson(res, 200, { waivers: items });
    }

    if (method === 'POST' && pathname === '/api/waivers') {
      const actor = requireAuth(state, req, 'waivers:write');
      const body = await readJsonBody(req);
      const terminal = findTerminal(state, body.terminalId);
      assertRegionAccess(actor, terminal.portRegion);
      const controlCode = String(body.controlCode || '').trim().toUpperCase();
      if (NON_WAIVABLE_CONTROLS.has(controlCode)) {
        return sendJson(res, 403, {
          error: `Control "${controlCode}" is a non-waivable statutory USCG MARSEC 105-4 / 33 CFR §101.650 mandate`,
          code: 'NON_WAIVABLE_STATUTORY_CONTROL',
        });
      }
      const created = store.mutate((s) => {
        const ttlDays = Math.min(90, Math.max(1, Number(body.durationDays || 30)));
        const rec = {
          id: randomId('wav'),
          terminalId: terminal.id,
          portRegion: terminal.portRegion,
          controlCode,
          justification: String(body.justification || 'Compensating physical/OT isolation control in place').trim(),
          compensatingControl: String(body.compensatingControl || 'Dedicated hardware firewall + 24/7 SOC watch').trim(),
          expiresAt: new Date(Date.now() + ttlDays * 24 * 3600 * 1000).toISOString(),
          status: 'PENDING_APPROVAL',
          certificateToken: null,
          createdBy: actor.id,
          approvedBy: null,
          createdAt: new Date().toISOString(),
          approvedAt: null,
        };
        s.waivers.unshift(rec);
        appendAudit(s, {
          action: 'WAIVER_REQUESTED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: terminal.portRegion,
          resourceType: 'waiver',
          resourceId: rec.id,
          summary: `Requested temporary waiver for ${controlCode} on ${terminal.unLocode}`,
        });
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
      if (!existing) {
        return sendJson(res, 404, { error: `Waiver "${waiverId}" not found`, code: 'WAIVER_NOT_FOUND' });
      }
      assertRegionAccess(actor, existing.portRegion);
      assertDualControl(existing.createdBy, actor);
      const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
        'PORT_COMPENSATING_WAIVER_APPROVED',
      ]);
      const approved = store.mutate((s) => {
        const target = s.waivers.find((w) => w.id === waiverId);
        const signed = signCertificate(s, 'PSWA1', {
          waiverId: target.id,
          terminalId: target.terminalId,
          controlCode: target.controlCode,
          expiresAt: target.expiresAt,
          esig,
        });
        target.status = 'APPROVED';
        target.certificateToken = signed.token;
        target.approvedBy = actor.id;
        target.approvedAt = esig.signedAt;
        appendAudit(s, {
          action: 'WAIVER_APPROVED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: target.portRegion,
          resourceType: 'waiver',
          resourceId: target.id,
          summary: `Approved compensating waiver for ${target.controlCode} with Ed25519 PSWA1`,
        });
        return { waiver: target, certificateToken: signed.token, kid: signed.kid, esig };
      });
      return sendJson(res, 200, approved);
    }

    // Governance: Regional / Global COTP Freeze (423) & 24h Posture Radar (429) & Key Rotation
    if (method === 'POST' && pathname === '/api/governance/freeze') {
      const actor = requireAuth(state, req, 'governance:freeze');
      const body = await readJsonBody(req);
      const scope = String(body.scope || 'ALL').toUpperCase();
      if (scope !== 'ALL' && !PORT_REGIONS.has(scope)) {
        return sendJson(res, 400, { error: `Invalid freeze scope "${scope}"`, code: 'INVALID_FREEZE_SCOPE' });
      }
      const freeze = store.mutate((s) => {
        if (!s.freezes) s.freezes = {};
        s.freezes[scope] = {
          scope,
          active: Boolean(body.active !== undefined ? body.active : true),
          reason: String(body.reason || 'USCG COTP MARSEC Level 3 / Emergency Crane Cyber Freeze').trim(),
          updatedBy: actor.id,
          updatedAt: new Date().toISOString(),
        };
        appendAudit(s, {
          action: s.freezes[scope].active ? 'REGION_FROZEN' : 'REGION_UNFROZEN',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: scope,
          resourceType: 'governance_freeze',
          resourceId: scope,
          summary: `COTP freeze ${s.freezes[scope].active ? 'ACTIVATED' : 'LIFTED'} for ${scope}`,
        });
        return s.freezes[scope];
      });
      sseHub.broadcast('governance.freeze', freeze, scope);
      return sendJson(res, 200, { freeze });
    }

    if (method === 'POST' && pathname === '/api/radar/run') {
      const actor = requireAuth(state, req, 'radar:run');
      const body = await readJsonBody(req);
      const last = (state.radarRuns || [])[0];
      if (last && !body.forceOverride) {
        const ageMs = Date.now() - new Date(last.generatedAt).getTime();
        if (ageMs < 24 * 3600 * 1000) {
          return sendJson(res, 429, {
            error: 'Port Posture Radar is rate-limited to one signed run per 24 hours',
            code: 'RADAR_COOLDOWN_ACTIVE',
            lastRunAt: last.generatedAt,
          });
        }
      }
      const run = store.mutate((s) => {
        const overview = buildFleetOverview(s, actor);
        const now = new Date().toISOString();
        const payload = {
          runId: randomId('rad'),
          totalTerminals: overview.totalTerminals,
          terminalsPassed: overview.terminalsPassed,
          terminalsBlocked: overview.terminalsBlocked,
          terminalsFrozen: overview.terminalsFrozen,
          totalExposureUsdCents: overview.totalExposureUsdCents,
          triggeredBy: actor.id,
          generatedAt: now,
        };
        const signed = signCertificate(s, 'PSPR1', payload);
        const record = {
          ...payload,
          certificateToken: signed.token,
          kid: signed.kid,
        };
        if (!Array.isArray(s.radarRuns)) s.radarRuns = [];
        s.radarRuns.unshift(record);
        s.radarRuns = s.radarRuns.slice(0, 50);
        appendAudit(s, {
          action: 'RADAR_EXECUTED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: actor.regionScope,
          resourceType: 'radar',
          resourceId: record.runId,
          summary: `Executed signed Port Posture Radar (${record.terminalsPassed}/${record.totalTerminals} PASS)`,
        });
        return record;
      });
      sseHub.broadcast('radar.completed', { runId: run.runId }, actor.regionScope);
      return sendJson(res, 200, { radar: run });
    }

    if (method === 'POST' && pathname === '/api/keys/rotate') {
      const actor = requireAuth(state, req, 'keys:rotate');
      const rotated = store.mutate((s) => {
        const nextKey = rotateSigningKey(s, actor);
        appendAudit(s, {
          action: 'SIGNING_KEY_ROTATED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: 'ALL',
          resourceType: 'jwks',
          resourceId: nextKey.kid,
          summary: `Rotated Ed25519 signing key to ${nextKey.kid}`,
        });
        return { activeKid: nextKey.kid, jwks: getJwksDocument(s) };
      });
      return sendJson(res, 200, rotated);
    }

    // 10-Year AES-256-GCM AAD SSI Regulatory Vault
    if (method === 'GET' && pathname === '/api/vault') {
      const actor = requireAuth(state, req, 'vault:read');
      const vault = ensureVaultKeys(state);
      const records = vault.records
        .filter((r) => canAccessPortRegion(actor, r.portRegion))
        .map(sanitizeVaultMeta);
      return sendJson(res, 200, { activeKekId: vault.activeKekId, records });
    }

    if (method === 'POST' && pathname === '/api/vault') {
      const actor = requireAuth(state, req, 'vault:write');
      const body = await readJsonBody(req);
      let portRegion = body.portRegion || 'USCG_MTSA_PACIFIC';
      if (body.terminalId && body.terminalId !== 'global') {
        const terminal = findTerminal(state, body.terminalId);
        portRegion = terminal.portRegion;
      }
      assertRegionAccess(actor, portRegion);
      const meta = store.mutate((s) => {
        const rec = storeVaultDocument(s, { ...body, portRegion }, actor);
        appendAudit(s, {
          action: 'VAULT_STORED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: portRegion,
          resourceType: 'vault_document',
          resourceId: rec.id,
          summary: `Encrypted SSI evidence "${rec.title}" into 10-yr AES-256-GCM vault`,
        });
        return rec;
      });
      return sendJson(res, 201, { record: meta });
    }

    match = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'vault:decrypt');
      const recordId = decodeURIComponent(match[1]);
      const vault = ensureVaultKeys(state);
      const rawRec = vault.records.find((r) => r.id === recordId);
      if (rawRec) assertRegionAccess(actor, rawRec.portRegion);
      const decrypted = decryptVaultDocument(state, recordId);
      store.mutate((s) => {
        appendAudit(s, {
          action: 'VAULT_DECRYPTED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: decrypted.portRegion,
          resourceType: 'vault_document',
          resourceId: decrypted.id,
          summary: `Decrypted SSI vault document "${decrypted.title}"`,
        });
      });
      return sendJson(res, 200, { document: decrypted });
    }

    if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
      const actor = requireAuth(state, req, 'vault:rotate');
      const rotated = store.mutate((s) => {
        const resRot = rotateVaultKek(s, actor);
        appendAudit(s, {
          action: 'VAULT_KEK_ROTATED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: 'ALL',
          resourceType: 'vault',
          resourceId: resRot.newKekId,
          summary: `Rotated SSI vault KEK to ${resRot.newKekId} (${resRot.rewrapped} DEKs rewrapped)`,
        });
        return resRot;
      });
      return sendJson(res, 200, rotated);
    }

    match = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'vault:hold');
      const recordId = decodeURIComponent(match[1]);
      const body = await readJsonBody(req);
      const meta = store.mutate((s) => {
        const updated = setVaultLegalHold(s, recordId, body.legalHold, body.reason);
        appendAudit(s, {
          action: updated.legalHold ? 'VAULT_LEGAL_HOLD_SET' : 'VAULT_LEGAL_HOLD_RELEASED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: updated.portRegion,
          resourceType: 'vault_document',
          resourceId: updated.id,
          summary: `Legal hold ${updated.legalHold ? 'ENABLED' : 'RELEASED'} on ${updated.id}`,
        });
        return updated;
      });
      return sendJson(res, 200, { record: meta });
    }

    match = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'vault:shred');
      const recordId = decodeURIComponent(match[1]);
      const body = await readJsonBody(req);
      const meta = store.mutate((s) => {
        const shredded = shredVaultDocument(s, recordId, {
          overrideRetention: Boolean(body.overrideRetention),
        });
        appendAudit(s, {
          action: 'VAULT_SHREDDED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: shredded.portRegion,
          resourceType: 'vault_document',
          resourceId: shredded.id,
          summary: `Cryptographically shredded vault document ${shredded.id}`,
        });
        return shredded;
      });
      return sendJson(res, 200, { record: meta });
    }

    // External Portal Admin Invites & Revocation
    if (method === 'GET' && pathname === '/api/portal-invites') {
      const actor = requireAuth(state, req, 'portal:admin');
      const invites = (state.portalInvites || [])
        .filter((i) => canAccessPortRegion(actor, i.portRegion))
        .map(({ pinHash, ...rest }) => rest);
      return sendJson(res, 200, { invites });
    }

    if (method === 'POST' && pathname === '/api/portal-invites') {
      const actor = requireAuth(state, req, 'portal:admin');
      const body = await readJsonBody(req);
      const terminal = findTerminal(state, body.terminalId);
      assertRegionAccess(actor, terminal.portRegion);
      const pin = String(body.pin || '551900').trim();
      const created = store.mutate((s) => {
        const rec = {
          id: randomId('inv'),
          inviteCode: String(body.inviteCode || `COTP-${randomId('P').slice(-6).toUpperCase()}`).toUpperCase(),
          terminalId: terminal.id,
          portRegion: terminal.portRegion,
          portalRole: String(body.portalRole || 'USCG_COTP_INSPECTOR').toUpperCase(),
          organization: String(body.organization || 'USCG COTP / Port Authority').trim(),
          pinHash: hashSecretPin(pin),
          status: 'ACTIVE',
          expiresAt: new Date(Date.now() + Number(body.ttlDays || 14) * 24 * 3600 * 1000).toISOString(),
          createdBy: actor.id,
          createdAt: new Date().toISOString(),
        };
        s.portalInvites.unshift(rec);
        appendAudit(s, {
          action: 'PORTAL_INVITE_CREATED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: terminal.portRegion,
          resourceType: 'portal_invite',
          resourceId: rec.id,
          summary: `Created portal invite ${rec.inviteCode} (${rec.portalRole})`,
        });
        const { pinHash, ...safe } = rec;
        return safe;
      });
      return sendJson(res, 201, { invite: created });
    }

    match = pathname.match(/^\/api\/portal-invites\/([^/]+)\/revoke$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'portal:admin');
      const inviteId = decodeURIComponent(match[1]);
      const body = await readJsonBody(req);
      const revoked = store.mutate((s) => {
        const inv = (s.portalInvites || []).find((i) => i.id === inviteId);
        if (!inv) {
          const err = new Error(`Portal invite "${inviteId}" not found`);
          err.status = 404;
          err.code = 'INVITE_NOT_FOUND';
          throw err;
        }
        inv.status = 'REVOKED';
        inv.revokedAt = new Date().toISOString();
        if (body.jti) {
          if (!Array.isArray(s.revokedJtis)) s.revokedJtis = [];
          s.revokedJtis.push(String(body.jti));
        }
        appendAudit(s, {
          action: 'PORTAL_INVITE_REVOKED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: inv.portRegion,
          resourceType: 'portal_invite',
          resourceId: inv.id,
          summary: `Revoked external portal invite ${inv.inviteCode}`,
        });
        const { pinHash, ...safe } = inv;
        return safe;
      });
      return sendJson(res, 200, { invite: revoked });
    }

    // Webhooks & Replay
    if (method === 'GET' && pathname === '/api/webhooks') {
      requireAuth(state, req, 'webhooks:read');
      return sendJson(res, 200, {
        webhooks: state.webhooks || [],
        deliveries: state.webhookDeliveries || [],
      });
    }

    if (method === 'POST' && pathname === '/api/webhooks') {
      const actor = requireAuth(state, req, 'webhooks:write');
      const body = await readJsonBody(req);
      const hook = store.mutate((s) => {
        const created = createWebhook(s, body, webhookOpts);
        appendAudit(s, {
          action: 'WEBHOOK_CREATED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: 'ALL',
          resourceType: 'webhook',
          resourceId: created.id,
          summary: `Registered compliance webhook "${created.name}"`,
        });
        return created;
      });
      return sendJson(res, 201, { webhook: hook });
    }

    match = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
    if (method === 'POST' && match) {
      const actor = requireAuth(state, req, 'webhooks:write');
      const webhookId = decodeURIComponent(match[1]);
      const hook = store.mutate((s) => {
        const updated = rotateWebhookSecret(s, webhookId);
        appendAudit(s, {
          action: 'WEBHOOK_SECRET_ROTATED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: 'ALL',
          resourceType: 'webhook',
          resourceId: updated.id,
          summary: `Rotated dual-secret HMAC key for webhook ${updated.id}`,
        });
        return updated;
      });
      return sendJson(res, 200, { webhook: hook });
    }

    match = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
    if (method === 'POST' && match) {
      requireAuth(state, req, 'webhooks:write');
      const deliveryId = decodeURIComponent(match[1]);
      const delivery = await replayDelivery(state, deliveryId, webhookOpts);
      store.save();
      return sendJson(res, 200, { delivery });
    }

    // Raw UTF-8 BOM Formula-Safe CSV Exports
    if (method === 'GET' && pathname === '/api/exports/ot-assets.csv') {
      requireAuth(state, req, 'exports:read');
      const terminalId = parsedUrl.searchParams.get('terminalId') || null;
      const buf = exportOtAssetsCsv(state, terminalId);
      return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
        'Content-Disposition': 'attachment; filename="portsecforge-ot-assets.csv"',
      });
    }

    if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
      requireAuth(state, req, 'exports:read');
      const terminalId = parsedUrl.searchParams.get('terminalId') || null;
      const buf = exportIncidentsCsv(state, terminalId);
      return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
        'Content-Disposition': 'attachment; filename="portsecforge-incidents.csv"',
      });
    }

    // Tamper-Evident SHA-256 Audit Chain
    if (method === 'GET' && pathname === '/api/audit-log') {
      requireAuth(state, req, 'audit:read');
      return sendJson(res, 200, {
        verification: verifyAuditChain(state.auditLog || []),
        entries: (state.auditLog || []).slice(-100).reverse(),
      });
    }

    return sendJson(res, 404, { error: `Route ${method} ${pathname} not found`, code: 'NOT_FOUND' });
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      const status = err && err.status ? err.status : 500;
      const code = err && err.code ? err.code : 'INTERNAL_ERROR';
      sendJson(res, status, { error: err.message || 'Internal Server Error', code });
    });
  });

  return {
    server,
    store,
    sseHub,
    listen(port = Number(process.env.PORT || 3119), host = '127.0.0.1') {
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
        if (typeof server.closeAllConnections === 'function') {
          server.closeAllConnections();
        }
        server.close(() => resolve());
      });
    },
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3119);
  const app = createPortSecForgeServer({ allowLoopbackWebhooks: process.env.ALLOW_LOOPBACK_WEBHOOKS === '1' });
  app.listen(port).then(({ url }) => {
    console.log(`PortSecForge Command Studio listening at ${url}`);
  });
}

module.exports = { createPortSecForgeServer };
