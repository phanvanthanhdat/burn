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
  canAccessPortRegion,
} = require('./security');
const {
  validateUnLocode,
  validateImoGisisId,
  validateUscgFspId,
  classifyTerminalScope,
  buildBaselineControls,
  evaluateOtAsset,
  evaluateCspAudit,
  evaluateRemoteOrPatchItem,
  evaluatePortIncident,
  SHA256_RE,
} = require('./portsec-engine');
const {
  NON_WAIVABLE_CODES,
  evaluateTerminalGate,
  buildPortOverview,
  runPortRadar,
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
  buildPortDossierBundle,
  exportPortDossierHtml,
  exportOtAssetsCsv,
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

function createPortSecForgeServer(options = {}) {
  const dataFile = options.dataFile || path.resolve(__dirname, '..', 'data', 'portsecforge-state.json');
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

  function requireRegionAccess(actor, portRegion) {
    if (!canAccessPortRegion(actor, portRegion)) {
      const err = new Error(`Actor region scope "${actor.regionScope}" cannot access port region "${portRegion}"`);
      err.status = 403;
      err.code = 'REGION_FORBIDDEN';
      throw err;
    }
  }

  function findTerminalOr404(state, terminalId) {
    const term = (state.terminals || []).find((t) => t.id === terminalId);
    if (!term) {
      const err = new Error(`Maritime port terminal "${terminalId}" not found`);
      err.status = 404;
      err.code = 'TERMINAL_NOT_FOUND';
      throw err;
    }
    return term;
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
          product: 'PortSecForge',
          version: '1.0.0',
          standards: st.meta.standards,
          terminalsCount: (st.terminals || []).length,
          activeSigningKid: st.signingKeys[0].kid,
          ts: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwksDocument(store.getState()));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const overview = buildPortOverview(store.getState(), { regionScope: 'ALL' });
        return sendJson(res, 200, {
          product: 'PortSecForge',
          totalTerminals: overview.totalTerminals,
          terminalsPassed: overview.terminalsPassed,
          terminalsBlocked: overview.terminalsBlocked,
          terminalsFrozen: overview.terminalsFrozen,
          totalStsCranes: overview.totalStsCranes,
          openIncidents: overview.openIncidents,
          status: overview.terminalsBlocked === 0 && overview.terminalsFrozen === 0 ? 'CLEARED' : 'ATTENTION_REQUIRED',
          generatedAt: overview.generatedAt,
        });
      }

      // 2. Offline-Capable Public Authoritative Validators
      if (method === 'POST' && pathname === '/api/validate/locode') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateUnLocode(body.locode || body.unLocode || ''));
      }

      if (method === 'POST' && pathname === '/api/validate/gisis') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateImoGisisId(body.gisis || body.imoGisisId || ''));
      }

      if (method === 'POST' && pathname === '/api/validate/fsp') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateUscgFspId(body.fsp || body.uscgFspId || ''));
      }

      // 3. Static Studio, Portal & Shadow-DOM Widget
      if (method === 'GET' && !pathname.startsWith('/api/')) {
        return serveStatic(req, res, pathname);
      }

      // 4. External Zero-Leakage USCG COTP Inspector & Crane OEM Portal API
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
          terminalId: invite.terminalId,
          portRegion: invite.portRegion,
          partnerType: invite.partnerType,
          partnerName: invite.partnerName,
        });
        appendAudit(st, {
          action: 'PORTAL_LOGIN',
          actorId: invite.id,
          actorRole: invite.partnerType,
          regionScope: invite.portRegion,
          resourceType: 'terminal',
          resourceId: invite.terminalId,
          summary: `External portal login by ${invite.partnerName}`,
        });
        store.save();
        return sendJson(res, 200, {
          token: signed.token,
          partnerName: invite.partnerName,
          partnerType: invite.partnerType,
          terminalId: invite.terminalId,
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
            regionScope: session.payload.portRegion,
            resourceType: 'terminal',
            resourceId: session.payload.terminalId,
            summary: 'External portal session revoked via logout',
          });
        });
        return sendJson(res, 200, { ok: true, revoked: true });
      }

      if (method === 'GET' && pathname === '/api/portal/dossier') {
        const session = requirePortalAuth(req);
        const st = store.getState();
        const bundle = buildPortDossierBundle(st, session.payload.terminalId);
        // Zero-Leakage Scoped Dossier: single terminal only, no other terminals or vault secrets
        return sendJson(res, 200, {
          partnerName: session.payload.partnerName,
          partnerType: session.payload.partnerType,
          schema: bundle.schema,
          terminal: bundle.terminal,
          gate: bundle.gate,
          controls: bundle.controls,
          otAssets: bundle.otAssets,
          cspAudits: bundle.cspAudits,
          craneVendors: bundle.craneVendors,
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
            terminalId: session.payload.terminalId,
            portRegion: session.payload.portRegion,
            vendorName,
            suppliesStsCranes: Boolean(body.suppliesStsCranes ?? true),
            marsec1054Attested: Boolean(body.marsec1054Attested ?? true),
            signedFirmwareSbom: Boolean(body.signedFirmwareSbom ?? true),
            noBackdoorModemCertified: Boolean(body.noBackdoorModemCertified ?? true),
            status: 'PENDING_REVIEW',
            certificate: null,
            submittedViaPortal: true,
            createdBy: session.payload.inviteId,
            approvedBy: null,
            createdAt: new Date().toISOString(),
            approvedAt: null,
          };
          st.craneVendors.unshift(rec);
          appendAudit(st, {
            action: 'PORTAL_VENDOR_SUBMITTED',
            actorId: session.payload.inviteId,
            actorRole: session.payload.partnerType,
            regionScope: session.payload.portRegion,
            resourceType: 'vendor',
            resourceId: rec.id,
            summary: `External portal submitted Crane/TOS vendor "${vendorName}" (gate paused pending CySO approval)`,
          });
          return rec;
        });
        await notifyAsync('vendor.portal_submitted', { vendorId: record.id, terminalId: record.terminalId }, record.portRegion);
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
        return sendJson(res, 200, buildPortOverview(store.getState(), actor));
      }

      // Terminals
      if (method === 'GET' && pathname === '/api/terminals') {
        const actor = requireAuth(req, 'terminals:read');
        const st = store.getState();
        const list = (st.terminals || [])
          .filter((t) => canAccessPortRegion(actor, t.portRegion))
          .map((t) => ({
            ...t,
            gate: evaluateTerminalGate(st, t.id),
          }));
        return sendJson(res, 200, { terminals: list });
      }

      if (method === 'POST' && pathname === '/api/terminals') {
        const actor = requireAuth(req, 'terminals:write');
        const body = await readJsonBody(req);
        const name = String(body.name || '').trim();
        if (!name) return sendJson(res, 400, { error: 'Terminal name is required', code: 'VALIDATION_ERROR' });

        const loc = validateUnLocode(body.unLocode);
        if (!loc.valid) return sendJson(res, 400, { error: loc.reason, code: 'INVALID_UN_LOCODE' });
        const gisis = validateImoGisisId(body.imoGisisId);
        if (!gisis.valid) return sendJson(res, 400, { error: gisis.reason, code: 'INVALID_IMO_GISIS' });
        const fsp = validateUscgFspId(body.uscgFspId);
        if (!fsp.valid) return sendJson(res, 400, { error: fsp.reason, code: 'INVALID_USCG_FSP' });

        const scope = classifyTerminalScope(body);
        requireRegionAccess(actor, scope.portRegion);

        const terminalId = String(body.id || randomId('term')).trim();
        const stNow = store.getState();
        if ((stNow.terminals || []).some((t) => t.id === terminalId)) {
          return sendJson(res, 409, { error: `Terminal "${terminalId}" already exists`, code: 'DUPLICATE_TERMINAL' });
        }

        const result = store.mutate((st) => {
          const term = {
            id: terminalId,
            name,
            unLocode: loc.normalized,
            imoGisisId: gisis.normalized,
            uscgFspId: fsp.normalized,
            cysoName: String(body.cysoName || actor.name).trim(),
            dailyBerthDemurrageUsd: Math.max(25000, Number(body.dailyBerthDemurrageUsd || 185000)),
            ...scope,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.terminals.push(term);
          const ctrls = buildBaselineControls(term.id, term.portRegion);
          st.controls.push(...ctrls);
          appendAudit(st, {
            action: 'TERMINAL_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: term.portRegion,
            resourceType: 'terminal',
            resourceId: term.id,
            summary: `Registered maritime port terminal "${term.name}" (${term.unLocode} / ${term.imoGisisId}) with 12 MTSA/ISPS controls`,
          });
          return { terminal: term, controlsCreated: ctrls.length };
        });

        await notifyAsync('terminal.created', { terminalId: result.terminal.id, unLocode: result.terminal.unLocode }, result.terminal.portRegion);
        return sendJson(res, 201, result);
      }

      const gateMatch = pathname.match(/^\/api\/terminals\/([^/]+)\/gate$/);
      if (method === 'GET' && gateMatch) {
        const actor = requireAuth(req, 'terminals:read');
        const st = store.getState();
        const term = findTerminalOr404(st, decodeURIComponent(gateMatch[1]));
        requireRegionAccess(actor, term.portRegion);
        return sendJson(res, 200, evaluateTerminalGate(st, term.id));
      }

      const certifyMatch = pathname.match(/^\/api\/terminals\/([^/]+)\/certify$/);
      if (method === 'POST' && certifyMatch) {
        const actor = requireAuth(req, 'terminals:certify');
        const body = await readJsonBody(req);
        const st = store.getState();
        const term = findTerminalOr404(st, decodeURIComponent(certifyMatch[1]));
        requireRegionAccess(actor, term.portRegion);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'MTSA_TERMINAL_CSP_CERTIFIED', [
          'MTSA_TERMINAL_CSP_CERTIFIED',
        ]);
        const gate = evaluateTerminalGate(st, term.id);
        if (gate.decision !== 'PASS') {
          return sendJson(res, 409, {
            error: `Cannot certify maritime terminal "${term.id}": gate decision is ${gate.decision}`,
            code: 'TERMINAL_GATE_BLOCKED',
            gate,
          });
        }

        const cert = store.mutate((s) => {
          const payload = {
            type: 'PORTSEC_TERMINAL_MTSA_CERTIFIED',
            terminalId: term.id,
            unLocode: term.unLocode,
            imoGisisId: term.imoGisisId,
            uscgFspId: term.uscgFspId,
            decision: gate.decision,
            controlsVerified: gate.controlsVerified,
            esig,
          };
          const signed = signCertificate(s, 'PTPF1', payload);
          const target = s.terminals.find((t) => t.id === term.id);
          target.lastCertifiedAt = esig.signedAt;
          target.certificate = signed.token;
          appendAudit(s, {
            action: 'TERMINAL_CERTIFIED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: term.portRegion,
            resourceType: 'terminal',
            resourceId: term.id,
            summary: `Sealed Ed25519 PTPF1 MTSA readiness certificate for ${term.name}`,
          });
          return signed;
        });

        await notifyAsync('terminal.certified', { terminalId: term.id, kid: cert.kid }, term.portRegion);
        return sendJson(res, 200, { certificate: cert.token, kid: cert.kid, payload: cert.payload });
      }

      const dossierMatch = pathname.match(/^\/api\/terminals\/([^/]+)\/dossier$/);
      if (method === 'GET' && dossierMatch) {
        const actor = requireAuth(req, 'exports:read');
        const st = store.getState();
        const term = findTerminalOr404(st, decodeURIComponent(dossierMatch[1]));
        requireRegionAccess(actor, term.portRegion);
        return sendJson(res, 200, buildPortDossierBundle(st, term.id));
      }

      const dossierHtmlMatch = pathname.match(/^\/api\/terminals\/([^/]+)\/dossier\.html$/);
      if (method === 'GET' && dossierHtmlMatch) {
        const actor = requireAuth(req, 'exports:read');
        const st = store.getState();
        const term = findTerminalOr404(st, decodeURIComponent(dossierHtmlMatch[1]));
        requireRegionAccess(actor, term.portRegion);
        return sendText(res, 200, 'text/html; charset=utf-8', exportPortDossierHtml(st, term.id));
      }

      // Controls
      if (method === 'GET' && pathname === '/api/controls') {
        const actor = requireAuth(req, 'controls:read');
        const tid = urlObj.searchParams.get('terminalId');
        const list = (store.getState().controls || []).filter(
          (c) => canAccessPortRegion(actor, c.portRegion) && (!tid || c.terminalId === tid)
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
        requireRegionAccess(actor, existing.portRegion);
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
            regionScope: c.portRegion,
            resourceType: 'control',
            resourceId: c.id,
            summary: `Updated control ${c.code} to ${c.status}`,
          });
          return c;
        });
        await notifyAsync('control.updated', { controlId: updated.id, status: updated.status }, updated.portRegion);
        return sendJson(res, 200, { control: updated });
      }

      // OT Assets (STS/RTG Cranes, TOS, Gate OCR, LNG SIS)
      if (method === 'GET' && pathname === '/api/ot-assets') {
        const actor = requireAuth(req, 'ot_assets:read');
        const tid = urlObj.searchParams.get('terminalId');
        const list = (store.getState().otAssets || [])
          .filter((a) => canAccessPortRegion(actor, a.portRegion) && (!tid || a.terminalId === tid))
          .map((a) => ({ ...a, evaluation: evaluateOtAsset(a) }));
        return sendJson(res, 200, { otAssets: list });
      }

      if (method === 'POST' && pathname === '/api/ot-assets') {
        const actor = requireAuth(req, 'ot_assets:write');
        const body = await readJsonBody(req);
        const st = store.getState();
        const term = findTerminalOr404(st, body.terminalId);
        requireRegionAccess(actor, term.portRegion);
        const name = String(body.name || '').trim();
        if (!name) return sendJson(res, 400, { error: 'OT asset name is required', code: 'VALIDATION_ERROR' });

        const rec = store.mutate((s) => {
          const item = {
            id: randomId('ot'),
            terminalId: term.id,
            portRegion: term.portRegion,
            name,
            assetClass: String(body.assetClass || 'STS_SHIP_TO_SHORE_CRANE').toUpperCase(),
            vendorName: String(body.vendorName || 'Unknown OEM').trim(),
            foreignManufacturedCrane: Boolean(body.foreignManufacturedCrane),
            cellularModemIsolated: Boolean(body.cellularModemIsolated),
            oemRemoteAccessDisabled: Boolean(body.oemRemoteAccessDisabled),
            otVlanSegmented: Boolean(body.otVlanSegmented),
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
          s.otAssets.unshift(item);
          appendAudit(s, {
            action: 'OT_ASSET_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: term.portRegion,
            resourceType: 'ot_asset',
            resourceId: item.id,
            summary: `Registered crane/TOS OT asset "${item.name}" (${item.assetClass})`,
          });
          return item;
        });
        return sendJson(res, 201, { otAsset: rec, evaluation: evaluateOtAsset(rec) });
      }

      const otApproveMatch = pathname.match(/^\/api\/ot-assets\/([^/]+)\/approve$/);
      if (method === 'POST' && otApproveMatch) {
        const actor = requireAuth(req, 'ot_assets:approve');
        const body = await readJsonBody(req);
        const assetId = decodeURIComponent(otApproveMatch[1]);
        const st = store.getState();
        const existing = (st.otAssets || []).find((a) => a.id === assetId);
        if (!existing) return sendJson(res, 404, { error: 'OT asset not found', code: 'OT_ASSET_NOT_FOUND' });
        requireRegionAccess(actor, existing.portRegion);

        if (existing.createdBy === actor.id) {
          return sendJson(res, 409, {
            error: 'Dual-control Separation of Duties violation: creator cannot self-approve OT asset',
            code: 'SOD_VIOLATION',
          });
        }
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'CRANE_TOS_OT_ISOLATION_APPROVED', [
          'CRANE_TOS_OT_ISOLATION_APPROVED',
        ]);

        // Atomic candidate validation BEFORE mutating state
        const candidate = {
          ...existing,
          cellularModemIsolated:
            body.cellularModemIsolated !== undefined ? Boolean(body.cellularModemIsolated) : existing.cellularModemIsolated,
          oemRemoteAccessDisabled:
            body.oemRemoteAccessDisabled !== undefined ? Boolean(body.oemRemoteAccessDisabled) : existing.oemRemoteAccessDisabled,
          otVlanSegmented: body.otVlanSegmented !== undefined ? Boolean(body.otVlanSegmented) : existing.otVlanSegmented,
          mfaEnforced: body.mfaEnforced !== undefined ? Boolean(body.mfaEnforced) : existing.mfaEnforced,
          plcRunSwitchLocked:
            body.plcRunSwitchLocked !== undefined ? Boolean(body.plcRunSwitchLocked) : existing.plcRunSwitchLocked,
          usbPortsLocked: body.usbPortsLocked !== undefined ? Boolean(body.usbPortsLocked) : existing.usbPortsLocked,
          firmwareSha256: body.firmwareSha256 !== undefined ? String(body.firmwareSha256).trim() : existing.firmwareSha256,
          approvalStatus: 'APPROVED',
        };
        const ev = evaluateOtAsset(candidate);
        if (!ev.compliant) {
          return sendJson(res, 409, {
            error: 'Cannot approve non-compliant crane/TOS OT asset under MARSEC 105-4 / 33 CFR 101 Subpart F',
            code: 'OT_ASSET_NON_COMPLIANT',
            blockers: ev.blockers,
          });
        }

        const out = store.mutate((s) => {
          const target = s.otAssets.find((a) => a.id === assetId);
          Object.assign(target, candidate);
          target.approvedBy = actor.id;
          target.approvedAt = esig.signedAt;
          const signed = signCertificate(s, 'PTOT1', {
            type: 'PORTSEC_OT_ASSET_APPROVED',
            assetId: target.id,
            terminalId: target.terminalId,
            assetClass: target.assetClass,
            firmwareSha256: target.firmwareSha256,
            esig,
          });
          target.certificate = signed.token;
          appendAudit(s, {
            action: 'OT_ASSET_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.portRegion,
            resourceType: 'ot_asset',
            resourceId: target.id,
            summary: `Approved OT asset "${target.name}" and sealed Ed25519 PTOT1 certificate`,
          });
          return { otAsset: target, certificate: signed.token, kid: signed.kid };
        });
        await notifyAsync('ot_asset.approved', { assetId: out.otAsset.id, terminalId: out.otAsset.terminalId }, out.otAsset.portRegion);
        return sendJson(res, 200, out);
      }

      // CSP Audits & Biannual Cyber Drills
      if (method === 'GET' && pathname === '/api/audits') {
        const actor = requireAuth(req, 'audits:read');
        const tid = urlObj.searchParams.get('terminalId');
        const list = (store.getState().cspAudits || [])
          .filter((r) => canAccessPortRegion(actor, r.portRegion) && (!tid || r.terminalId === tid))
          .map((r) => ({ ...r, evaluation: evaluateCspAudit(r) }));
        return sendJson(res, 200, { audits: list });
      }

      if (method === 'POST' && pathname === '/api/audits') {
        const actor = requireAuth(req, 'audits:write');
        const body = await readJsonBody(req);
        const st = store.getState();
        const term = findTerminalOr404(st, body.terminalId);
        requireRegionAccess(actor, term.portRegion);

        const rec = store.mutate((s) => {
          const item = {
            id: randomId('aud'),
            terminalId: term.id,
            portRegion: term.portRegion,
            stage: String(body.stage || 'MTSA_CSP_BIENNIAL_AUDIT').toUpperCase(),
            title: String(body.title || 'USCG MTSA CSP & MARSEC 105-4 Inspection').trim(),
            unmanagedCraneModems: Number(body.unmanagedCraneModems ?? 0),
            mfaCoveragePct: Number(body.mfaCoveragePct ?? 0),
            otAssetInventoryCoveragePct: Number(body.otAssetInventoryCoveragePct ?? 0),
            logRetentionMonths: Number(body.logRetentionMonths ?? 0),
            criticalFindingsOpen: Number(body.criticalFindingsOpen ?? 0),
            manualBerthGateFallbackVerified: Boolean(body.manualBerthGateFallbackVerified),
            offlineGoldenBackupSha256: String(body.offlineGoldenBackupSha256 || '').trim(),
            approvalStatus: 'PENDING',
            certificate: null,
            createdBy: actor.id,
            approvedBy: null,
            createdAt: new Date().toISOString(),
            approvedAt: null,
          };
          s.cspAudits.unshift(item);
          appendAudit(s, {
            action: 'CSP_AUDIT_SUBMITTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: term.portRegion,
            resourceType: 'audit',
            resourceId: item.id,
            summary: `Submitted ${item.stage} "${item.title}"`,
          });
          return item;
        });
        return sendJson(res, 201, { audit: rec, evaluation: evaluateCspAudit(rec) });
      }

      const audApproveMatch = pathname.match(/^\/api\/audits\/([^/]+)\/approve$/);
      if (method === 'POST' && audApproveMatch) {
        const actor = requireAuth(req, 'audits:approve');
        const body = await readJsonBody(req);
        const auditId = decodeURIComponent(audApproveMatch[1]);
        const st = store.getState();
        const existing = (st.cspAudits || []).find((a) => a.id === auditId);
        if (!existing) return sendJson(res, 404, { error: 'CSP audit not found', code: 'AUDIT_NOT_FOUND' });
        requireRegionAccess(actor, existing.portRegion);

        if (existing.createdBy === actor.id) {
          return sendJson(res, 409, { error: 'Dual-control SoD violation: creator cannot self-approve audit', code: 'SOD_VIOLATION' });
        }
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'MTSA_DRILL_COTP_AUDIT_APPROVED', [
          'MTSA_DRILL_COTP_AUDIT_APPROVED',
        ]);

        const candidate = {
          ...existing,
          unmanagedCraneModems:
            body.unmanagedCraneModems !== undefined ? Number(body.unmanagedCraneModems) : existing.unmanagedCraneModems,
          mfaCoveragePct: body.mfaCoveragePct !== undefined ? Number(body.mfaCoveragePct) : existing.mfaCoveragePct,
          otAssetInventoryCoveragePct:
            body.otAssetInventoryCoveragePct !== undefined
              ? Number(body.otAssetInventoryCoveragePct)
              : existing.otAssetInventoryCoveragePct,
          logRetentionMonths:
            body.logRetentionMonths !== undefined ? Number(body.logRetentionMonths) : existing.logRetentionMonths,
          criticalFindingsOpen:
            body.criticalFindingsOpen !== undefined ? Number(body.criticalFindingsOpen) : existing.criticalFindingsOpen,
          manualBerthGateFallbackVerified:
            body.manualBerthGateFallbackVerified !== undefined
              ? Boolean(body.manualBerthGateFallbackVerified)
              : existing.manualBerthGateFallbackVerified,
          offlineGoldenBackupSha256:
            body.offlineGoldenBackupSha256 !== undefined
              ? String(body.offlineGoldenBackupSha256).trim()
              : existing.offlineGoldenBackupSha256,
          approvalStatus: 'APPROVED',
        };
        const ev = evaluateCspAudit(candidate);
        if (!ev.ready) {
          return sendJson(res, 409, {
            error: 'Cannot approve CSP audit with open MARSEC 105-4 / MFA / fallback blockers',
            code: 'CSP_AUDIT_BLOCKED',
            blockers: ev.blockers,
          });
        }

        const out = store.mutate((s) => {
          const target = s.cspAudits.find((a) => a.id === auditId);
          Object.assign(target, candidate);
          target.approvedBy = actor.id;
          target.approvedAt = esig.signedAt;
          const signed = signCertificate(s, 'PTAU1', {
            type: 'PORTSEC_CSP_AUDIT_APPROVED',
            auditId: target.id,
            terminalId: target.terminalId,
            stage: target.stage,
            esig,
          });
          target.certificate = signed.token;
          appendAudit(s, {
            action: 'CSP_AUDIT_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.portRegion,
            resourceType: 'audit',
            resourceId: target.id,
            summary: `Approved ${target.stage} and sealed Ed25519 PTAU1 certificate`,
          });
          return { audit: target, certificate: signed.token, kid: signed.kid };
        });
        await notifyAsync('audit.approved', { auditId: out.audit.id, terminalId: out.audit.terminalId }, out.audit.portRegion);
        return sendJson(res, 200, out);
      }

      // Crane OEM Remote-Access Sessions & CISA KEV OT Patches
      if (method === 'GET' && pathname === '/api/remote-patches') {
        const actor = requireAuth(req, 'remote_patches:read');
        const tid = urlObj.searchParams.get('terminalId');
        const list = (store.getState().remotePatchItems || [])
          .filter((m) => canAccessPortRegion(actor, m.portRegion) && (!tid || m.terminalId === tid))
          .map((m) => ({ ...m, evaluation: evaluateRemoteOrPatchItem(m) }));
        return sendJson(res, 200, { remotePatches: list });
      }

      if (method === 'POST' && pathname === '/api/remote-patches') {
        const actor = requireAuth(req, 'remote_patches:write');
        const body = await readJsonBody(req);
        const st = store.getState();
        const term = findTerminalOr404(st, body.terminalId);
        requireRegionAccess(actor, term.portRegion);

        const rec = store.mutate((s) => {
          const item = {
            id: randomId('rp'),
            terminalId: term.id,
            portRegion: term.portRegion,
            kind: String(body.kind || 'CRANE_OEM_REMOTE_SESSION').toUpperCase(),
            title: String(body.title || 'Crane OEM Maintenance Session / OT Patch').trim(),
            kioskCleanEngines: Number(body.kioskCleanEngines ?? 0),
            killSwitchTested: Boolean(body.killSwitchTested),
            cysoEscortAssigned: Boolean(body.cysoEscortAssigned),
            sessionDurationHours: Number(body.sessionDurationHours ?? 0),
            payloadSha256: String(body.payloadSha256 || '').trim(),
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
          s.remotePatchItems.unshift(item);
          appendAudit(s, {
            action: 'REMOTE_PATCH_SUBMITTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: term.portRegion,
            resourceType: 'remote_patch',
            resourceId: item.id,
            summary: `Logged ${item.kind} "${item.title}"`,
          });
          return item;
        });
        return sendJson(res, 201, { remotePatch: rec, evaluation: evaluateRemoteOrPatchItem(rec) });
      }

      const rpApproveMatch = pathname.match(/^\/api\/remote-patches\/([^/]+)\/approve$/);
      if (method === 'POST' && rpApproveMatch) {
        const actor = requireAuth(req, 'remote_patches:approve');
        const body = await readJsonBody(req);
        const itemId = decodeURIComponent(rpApproveMatch[1]);
        const st = store.getState();
        const existing = (st.remotePatchItems || []).find((m) => m.id === itemId);
        if (!existing) return sendJson(res, 404, { error: 'Remote/patch item not found', code: 'ITEM_NOT_FOUND' });
        requireRegionAccess(actor, existing.portRegion);

        if (existing.createdBy === actor.id) {
          return sendJson(res, 409, { error: 'Dual-control SoD violation: creator cannot self-approve', code: 'SOD_VIOLATION' });
        }
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'CRANE_REMOTE_KEV_PATCH_APPROVED', [
          'CRANE_REMOTE_KEV_PATCH_APPROVED',
        ]);

        const candidate = {
          ...existing,
          kioskCleanEngines:
            body.kioskCleanEngines !== undefined ? Number(body.kioskCleanEngines) : existing.kioskCleanEngines,
          killSwitchTested: body.killSwitchTested !== undefined ? Boolean(body.killSwitchTested) : existing.killSwitchTested,
          cysoEscortAssigned:
            body.cysoEscortAssigned !== undefined ? Boolean(body.cysoEscortAssigned) : existing.cysoEscortAssigned,
          sessionDurationHours:
            body.sessionDurationHours !== undefined ? Number(body.sessionDurationHours) : existing.sessionDurationHours,
          payloadSha256: body.payloadSha256 !== undefined ? String(body.payloadSha256).trim() : existing.payloadSha256,
          patchStatus: body.patchStatus !== undefined ? String(body.patchStatus).toUpperCase() : existing.patchStatus,
          compensatingControls:
            body.compensatingControls !== undefined
              ? String(body.compensatingControls).trim()
              : existing.compensatingControls,
          approvalStatus: 'APPROVED',
        };
        const ev = evaluateRemoteOrPatchItem(candidate);
        if (!ev.compliant) {
          return sendJson(res, 409, {
            error: 'Cannot approve non-compliant Crane OEM remote session or KEV OT patch',
            code: 'REMOTE_PATCH_NON_COMPLIANT',
            blockers: ev.blockers,
          });
        }

        const out = store.mutate((s) => {
          const target = s.remotePatchItems.find((m) => m.id === itemId);
          Object.assign(target, candidate);
          target.approvedBy = actor.id;
          target.approvedAt = esig.signedAt;
          const signed = signCertificate(s, 'PTRM1', {
            type: 'PORTSEC_REMOTE_PATCH_APPROVED',
            itemId: target.id,
            terminalId: target.terminalId,
            kind: target.kind,
            esig,
          });
          target.certificate = signed.token;
          appendAudit(s, {
            action: 'REMOTE_PATCH_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.portRegion,
            resourceType: 'remote_patch',
            resourceId: target.id,
            summary: `Approved ${target.kind} "${target.title}" and sealed Ed25519 PTRM1 certificate`,
          });
          return { remotePatch: target, certificate: signed.token, kid: signed.kid };
        });
        await notifyAsync('remote_patch.approved', { itemId: out.remotePatch.id }, out.remotePatch.portRegion);
        return sendJson(res, 200, out);
      }

      // Incidents (Immediate USCG NRC 1h / 24h EU NIS2 / 72h CISA)
      if (method === 'GET' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:read');
        const tid = urlObj.searchParams.get('terminalId');
        const list = (store.getState().incidents || [])
          .filter((i) => canAccessPortRegion(actor, i.portRegion) && (!tid || i.terminalId === tid))
          .map((i) => ({ ...i, evaluation: evaluatePortIncident(i) }));
        return sendJson(res, 200, { incidents: list });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:write');
        const body = await readJsonBody(req);
        const st = store.getState();
        const term = findTerminalOr404(st, body.terminalId);
        requireRegionAccess(actor, term.portRegion);

        const rec = store.mutate((s) => {
          const item = {
            id: randomId('inc'),
            terminalId: term.id,
            portRegion: term.portRegion,
            category: String(body.category || 'CRANE_OT_UNAUTHORIZED_ACCESS').toUpperCase(),
            notificationTier: String(body.notificationTier || 'IMMEDIATE_USCG_NRC_1H').toUpperCase(),
            severity: String(body.severity || 'CRITICAL').toUpperCase(),
            status: 'OPEN',
            summary: String(body.summary || 'Maritime terminal OT cyber incident').trim(),
            detectedAt: body.detectedAt || new Date().toISOString(),
            nrcNotifiedAt: body.nrcNotifiedAt || null,
            nrcReportNumber: body.nrcReportNumber || null,
            safeBerthStopVerified: Boolean(body.safeBerthStopVerified),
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
            regionScope: term.portRegion,
            resourceType: 'incident',
            resourceId: item.id,
            summary: `Opened ${item.notificationTier} incident (${item.severity}): ${item.summary}`,
          });
          return item;
        });
        await notifyAsync('incident.opened', { incidentId: rec.id, terminalId: rec.terminalId }, rec.portRegion);
        return sendJson(res, 201, { incident: rec, evaluation: evaluatePortIncident(rec) });
      }

      const incNotifyMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/notify-nrc$/);
      if (method === 'POST' && incNotifyMatch) {
        const actor = requireAuth(req, 'incidents:write');
        const body = await readJsonBody(req);
        const incId = decodeURIComponent(incNotifyMatch[1]);
        const st = store.getState();
        const existing = (st.incidents || []).find((i) => i.id === incId);
        if (!existing) return sendJson(res, 404, { error: 'Incident not found', code: 'INCIDENT_NOT_FOUND' });
        requireRegionAccess(actor, existing.portRegion);

        const updated = store.mutate((s) => {
          const target = s.incidents.find((i) => i.id === incId);
          target.nrcNotifiedAt = body.nrcNotifiedAt || new Date().toISOString();
          target.nrcReportNumber = String(body.nrcReportNumber || `NRC-${Date.now().toString().slice(-6)}`);
          if (body.safeBerthStopVerified !== undefined) {
            target.safeBerthStopVerified = Boolean(body.safeBerthStopVerified);
          }
          target.status = 'REPORTED_TO_NRC';
          appendAudit(s, {
            action: 'INCIDENT_NRC_NOTIFIED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.portRegion,
            resourceType: 'incident',
            resourceId: target.id,
            summary: `Logged USCG NRC / Maritime CSIRT notification ${target.nrcReportNumber}`,
          });
          return target;
        });
        return sendJson(res, 200, { incident: updated, evaluation: evaluatePortIncident(updated) });
      }

      const incCloseMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/);
      if (method === 'POST' && incCloseMatch) {
        const actor = requireAuth(req, 'incidents:close');
        const body = await readJsonBody(req);
        const incId = decodeURIComponent(incCloseMatch[1]);
        const st = store.getState();
        const existing = (st.incidents || []).find((i) => i.id === incId);
        if (!existing) return sendJson(res, 404, { error: 'Incident not found', code: 'INCIDENT_NOT_FOUND' });
        requireRegionAccess(actor, existing.portRegion);

        if (existing.createdBy === actor.id) {
          return sendJson(res, 409, { error: 'Dual-control SoD violation: creator cannot self-close incident', code: 'SOD_VIOLATION' });
        }
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'USCG_NRC_NIS2_INCIDENT_CLOSED', [
          'USCG_NRC_NIS2_INCIDENT_CLOSED',
        ]);
        const safeBerth = body.safeBerthStopVerified !== undefined ? Boolean(body.safeBerthStopVerified) : existing.safeBerthStopVerified;
        if (!existing.nrcNotifiedAt) {
          return sendJson(res, 409, {
            error: 'Cannot close maritime cyber incident before logging USCG NRC / Maritime CSIRT notification',
            code: 'NRC_NOTIFICATION_REQUIRED',
          });
        }
        if (!safeBerth) {
          return sendJson(res, 409, {
            error: 'Cannot close incident without verifying COTP safe berth/crane emergency-stop continuity',
            code: 'SAFE_BERTH_VERIFICATION_REQUIRED',
          });
        }

        const out = store.mutate((s) => {
          const target = s.incidents.find((i) => i.id === incId);
          target.safeBerthStopVerified = true;
          target.status = 'CLOSED';
          target.closedBy = actor.id;
          target.closedAt = esig.signedAt;
          target.rootCauseSummary = String(body.rootCauseSummary || 'Contained and verified clean').trim();
          const signed = signCertificate(s, 'PTIN1', {
            type: 'PORTSEC_INCIDENT_CLOSED',
            incidentId: target.id,
            terminalId: target.terminalId,
            nrcReportNumber: target.nrcReportNumber,
            esig,
          });
          target.certificate = signed.token;
          appendAudit(s, {
            action: 'INCIDENT_CLOSED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.portRegion,
            resourceType: 'incident',
            resourceId: target.id,
            summary: `Closed incident ${target.id} and sealed Ed25519 PTIN1 certificate`,
          });
          return { incident: target, certificate: signed.token, kid: signed.kid };
        });
        await notifyAsync('incident.closed', { incidentId: out.incident.id }, out.incident.portRegion);
        return sendJson(res, 200, out);
      }

      // Crane OEM & TOS Vendors
      if (method === 'GET' && pathname === '/api/vendors') {
        const actor = requireAuth(req, 'vendors:read');
        const list = (store.getState().craneVendors || []).filter((v) => canAccessPortRegion(actor, v.portRegion));
        return sendJson(res, 200, { vendors: list });
      }

      if (method === 'POST' && pathname === '/api/vendors') {
        const actor = requireAuth(req, 'vendors:write');
        const body = await readJsonBody(req);
        const st = store.getState();
        const term = findTerminalOr404(st, body.terminalId);
        requireRegionAccess(actor, term.portRegion);
        const vendorName = String(body.vendorName || '').trim();
        if (!vendorName) return sendJson(res, 400, { error: 'vendorName is required', code: 'VALIDATION_ERROR' });

        const rec = store.mutate((s) => {
          const item = {
            id: randomId('vnd'),
            terminalId: term.id,
            portRegion: term.portRegion,
            vendorName,
            suppliesStsCranes: Boolean(body.suppliesStsCranes ?? true),
            marsec1054Attested: Boolean(body.marsec1054Attested),
            signedFirmwareSbom: Boolean(body.signedFirmwareSbom),
            noBackdoorModemCertified: Boolean(body.noBackdoorModemCertified),
            status: 'PENDING_REVIEW',
            certificate: null,
            createdBy: actor.id,
            approvedBy: null,
            createdAt: new Date().toISOString(),
            approvedAt: null,
          };
          s.craneVendors.unshift(item);
          appendAudit(s, {
            action: 'VENDOR_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: term.portRegion,
            resourceType: 'vendor',
            resourceId: item.id,
            summary: `Registered Crane/TOS vendor "${item.vendorName}"`,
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
        const existing = (st.craneVendors || []).find((v) => v.id === vndId);
        if (!existing) return sendJson(res, 404, { error: 'Vendor not found', code: 'VENDOR_NOT_FOUND' });
        requireRegionAccess(actor, existing.portRegion);

        if (existing.createdBy === actor.id) {
          return sendJson(res, 409, { error: 'Dual-control SoD violation: creator cannot self-approve vendor', code: 'SOD_VIOLATION' });
        }
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'CRANE_TOS_OEM_VENDOR_APPROVED', [
          'CRANE_TOS_OEM_VENDOR_APPROVED',
        ]);

        const suppliesStsCranes =
          body.suppliesStsCranes !== undefined ? Boolean(body.suppliesStsCranes) : existing.suppliesStsCranes;
        const marsec1054Attested =
          body.marsec1054Attested !== undefined ? Boolean(body.marsec1054Attested) : existing.marsec1054Attested;
        if (suppliesStsCranes && !marsec1054Attested) {
          return sendJson(res, 409, {
            error: 'STS Crane OEM requires USCG MARSEC Directive 105-4 attestation before approval',
            code: 'MARSEC_105_4_ATTESTATION_REQUIRED',
          });
        }

        const out = store.mutate((s) => {
          const target = s.craneVendors.find((v) => v.id === vndId);
          target.suppliesStsCranes = suppliesStsCranes;
          target.marsec1054Attested = marsec1054Attested;
          if (body.signedFirmwareSbom !== undefined) target.signedFirmwareSbom = Boolean(body.signedFirmwareSbom);
          if (body.noBackdoorModemCertified !== undefined) {
            target.noBackdoorModemCertified = Boolean(body.noBackdoorModemCertified);
          }
          target.status = 'APPROVED';
          target.approvedBy = actor.id;
          target.approvedAt = esig.signedAt;
          const signed = signCertificate(s, 'PTVN1', {
            type: 'PORTSEC_CRANE_VENDOR_APPROVED',
            vendorId: target.id,
            terminalId: target.terminalId,
            vendorName: target.vendorName,
            esig,
          });
          target.certificate = signed.token;
          appendAudit(s, {
            action: 'VENDOR_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.portRegion,
            resourceType: 'vendor',
            resourceId: target.id,
            summary: `Approved Crane/TOS vendor "${target.vendorName}" and sealed Ed25519 PTVN1 certificate`,
          });
          return { vendor: target, certificate: signed.token, kid: signed.kid };
        });
        await notifyAsync('vendor.approved', { vendorId: out.vendor.id }, out.vendor.portRegion);
        return sendJson(res, 200, out);
      }

      // Waivers (Non-Waivable Statutory Guard + Bounded Compensating Waivers)
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:read');
        const list = (store.getState().waivers || []).filter((w) => canAccessPortRegion(actor, w.portRegion));
        return sendJson(res, 200, { waivers: list });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:write');
        const body = await readJsonBody(req);
        const st = store.getState();
        const term = findTerminalOr404(st, body.terminalId);
        requireRegionAccess(actor, term.portRegion);

        const waivedRef = String(body.waivedRef || '').trim().toUpperCase();
        if (!waivedRef) return sendJson(res, 400, { error: 'waivedRef is required', code: 'VALIDATION_ERROR' });
        if (NON_WAIVABLE_CODES.has(waivedRef)) {
          return sendJson(res, 403, {
            error: `Statutory control "${waivedRef}" cannot be waived under 33 CFR Part 101 Subpart F / 49 CFR Part 1520`,
            code: 'NON_WAIVABLE_STATUTORY_CONTROL',
          });
        }
        const compensatingMeasures = String(body.compensatingMeasures || '').trim();
        if (compensatingMeasures.length < 15) {
          return sendJson(res, 400, {
            error: 'compensatingMeasures (>=15 chars) is required for MTSA Alternative Security Program waiver',
            code: 'VALIDATION_ERROR',
          });
        }
        const days = Math.min(90, Math.max(1, Number(body.durationDays || 30)));
        const expiresAt = body.expiresAt || new Date(Date.now() + days * 24 * 3600 * 1000).toISOString();

        const rec = store.mutate((s) => {
          const item = {
            id: randomId('wav'),
            terminalId: term.id,
            portRegion: term.portRegion,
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
            regionScope: term.portRegion,
            resourceType: 'waiver',
            resourceId: item.id,
            summary: `Requested temporary MTSA compensating waiver for ${waivedRef}`,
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
        requireRegionAccess(actor, existing.portRegion);

        if (existing.createdBy === actor.id) {
          return sendJson(res, 409, { error: 'Dual-control SoD violation: creator cannot self-approve waiver', code: 'SOD_VIOLATION' });
        }
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'MTSA_ALTERNATIVE_WAIVER_APPROVED', [
          'MTSA_ALTERNATIVE_WAIVER_APPROVED',
        ]);

        const out = store.mutate((s) => {
          const target = s.waivers.find((w) => w.id === wavId);
          target.status = 'APPROVED';
          target.approvedBy = actor.id;
          target.approvedAt = esig.signedAt;
          const signed = signCertificate(s, 'PTWA1', {
            type: 'PORTSEC_COMPENSATING_WAIVER_APPROVED',
            waiverId: target.id,
            terminalId: target.terminalId,
            waivedRef: target.waivedRef,
            expiresAt: target.expiresAt,
            esig,
          });
          target.certificate = signed.token;
          appendAudit(s, {
            action: 'WAIVER_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.portRegion,
            resourceType: 'waiver',
            resourceId: target.id,
            summary: `Approved compensating waiver for ${target.waivedRef} and sealed Ed25519 PTWA1 certificate`,
          });
          return { waiver: target, certificate: signed.token, kid: signed.kid };
        });
        return sendJson(res, 200, out);
      }

      // Governance COTP Cyber Freeze & Signed Posture Radar
      if (method === 'GET' && pathname === '/api/governance/freezes') {
        const actor = requireAuth(req, 'overview:read');
        return sendJson(res, 200, { freezes: store.getState().freezes || [] });
      }

      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, 'governance:freeze');
        const body = await readJsonBody(req);
        const terminalId = String(body.terminalId || 'ALL');
        const reason = String(body.reason || 'USCG COTP Maritime Cyber Security Freeze').trim();
        const rec = store.mutate((s) => {
          const item = {
            id: randomId('frz'),
            terminalId,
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
            summary: `Activated maritime freeze on ${terminalId}: ${reason}`,
          });
          return item;
        });
        await notifyAsync('governance.freeze', { freezeId: rec.id, terminalId: rec.terminalId }, 'ALL');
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
            summary: `Released maritime freeze on ${f.terminalId}`,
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
            error: 'Fleet posture radar is within 24-hour cooldown window (pass force: true to override)',
            code: 'RADAR_COOLDOWN',
            lastRadarRunAt: st.lastRadarRunAt,
          });
        }
        const run = store.mutate((s) => {
          const r = runPortRadar(s, actor);
          appendAudit(s, {
            action: 'RADAR_EXECUTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: actor.regionScope,
            resourceType: 'radar',
            resourceId: r.id,
            summary: `Executed signed PortSecForge Posture Radar (PTPR1) — ${r.alertsCount} alerts`,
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

      // 10-Year AES-256-GCM AAD SSI Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:read');
        const st = store.getState();
        const list = ((st.vault && st.vault.records) || [])
          .filter((r) => canAccessPortRegion(actor, r.portRegion))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, { activeKekId: st.vault && st.vault.activeKekId, records: list });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:write');
        const body = await readJsonBody(req);
        const st = store.getState();
        let portRegion = String(body.portRegion || 'USCG_PACIFIC_AREA').toUpperCase();
        if (body.terminalId && body.terminalId !== 'global') {
          const term = findTerminalOr404(st, body.terminalId);
          portRegion = term.portRegion;
        }
        requireRegionAccess(actor, portRegion);
        const meta = store.mutate((s) => {
          const m = storeVaultDocument(s, { ...body, portRegion }, actor);
          appendAudit(s, {
            action: 'VAULT_DOCUMENT_STORED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: portRegion,
            resourceType: 'vault',
            resourceId: m.id,
            summary: `Encrypted 10-yr AES-256-GCM SSI document "${m.title}"`,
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
            summary: `Rotated SSI vault KEK and rewrapped ${r.rewrapped} active DEK(s)`,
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
        if (rawRec) requireRegionAccess(actor, rawRec.portRegion);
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
            regionScope: m.portRegion,
            resourceType: 'vault',
            resourceId: m.id,
            summary: `Set SSI legalHold=${m.legalHold} on ${m.id}`,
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
            regionScope: m.portRegion,
            resourceType: 'vault',
            resourceId: m.id,
            summary: `Cryptographically shredded SSI vault document ${m.id}`,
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
        const term = findTerminalOr404(st, body.terminalId);
        const code = String(body.code || `COTP-${Date.now().toString(36).toUpperCase()}`).trim().toUpperCase();
        const pin = String(body.pin || '105499').trim();
        const invite = store.mutate((s) => {
          const rec = {
            id: randomId('inv'),
            code,
            pinHash: hashSecretPin(pin),
            terminalId: term.id,
            portRegion: term.portRegion,
            partnerType: String(body.partnerType || 'USCG_COTP_INSPECTOR').toUpperCase(),
            partnerName: String(body.partnerName || 'External USCG COTP Inspector').trim(),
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
            regionScope: term.portRegion,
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
            regionScope: target.portRegion,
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
      if (method === 'GET' && pathname === '/api/exports/ot-assets.csv') {
        const actor = requireAuth(req, 'exports:read');
        return sendText(res, 200, 'text/csv; charset=utf-8', exportOtAssetsCsv(store.getState(), actor.regionScope));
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
    listen(port = Number(process.env.PORTSECFORGE_PORT || 3120), host = '127.0.0.1') {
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
  const instance = createPortSecForgeServer();
  instance.listen().then(({ url }) => {
    console.log(`PortSecForge USCG MTSA 33 CFR 101 Subpart F / MARSEC 105-4 Studio listening on ${url}`);
  });
}

module.exports = { createPortSecForgeServer };
