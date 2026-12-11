'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createSeededState } = require('./seed');
const {
  assertNoPrototypePollution,
  hasPermission,
  canAccessMemberState,
  securityHeaders,
  getJwks,
  rotateSigningKeys,
  verifyCertificateOffline,
  verifyPortalToken,
  verifyAuditChain,
  appendAudit,
} = require('./security');
const {
  PSP_TYPES,
  NON_WAIVABLE_PROHIBITIONS,
  ALLOWED_WAIVER_TYPES,
  validateIban,
  validateBic,
  validateLei,
  evaluateFeeParity,
  evaluateVopMatch,
} = require('./psr-engine');
const {
  assertMemberStateAccess,
  registerPsp,
  updatePspFeeSchedule,
  certifyPspReadiness,
  executeVopCheck,
  recordInstantTransfer,
  runDailySanctionsSweep,
  certifySanctionsSweep,
  submitAppFraudClaim,
  decideAppFraudClaim,
  requestWaiver,
  approveWaiver,
  setSupervisoryFreeze,
  evaluatePspGate,
  runPostureRadar,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalTokenOrInvite,
  getPortalWorkspace,
  getOverview,
  getPublicPosture,
} = require('./compliance-engine');
const {
  ensureVault,
  storeVaultDocument,
  sanitizeVaultMeta,
  decryptVaultDocument,
  rotateVaultKek,
  setLegalHold,
  shredVaultDocument,
} = require('./vault-engine');
const {
  createWebhookEndpoint,
  rotateWebhookSecret,
  dispatchEvent,
  replayDelivery,
} = require('./webhook-engine');
const {
  exportPspsCsv,
  exportVopCsv,
  exportTransfersCsv,
  exportFraudCsv,
  exportAuditCsv,
  buildEpcVopPackage,
  buildEbaAnnualReport,
  buildEbaSupervisoryDossierHtml,
  buildPrometheusMetrics,
  buildForensicBundle,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml; charset=utf-8',
};

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

function sendBuffer(res, status, buf, contentType, extraHeaders = {}) {
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...extraHeaders,
  });
  res.end(buf);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > 2 * 1024 * 1024) {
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
        if (!err.status) {
          err.status = 400;
          err.code = 'INVALID_JSON';
        }
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, filename) {
  const safeName = path.basename(filename);
  const fullPath = path.join(PUBLIC_DIR, safeName);
  if (!fs.existsSync(fullPath)) {
    sendJson(res, 404, { error: 'Static asset not found' });
    return;
  }
  const ext = path.extname(safeName).toLowerCase();
  const buf = fs.readFileSync(fullPath);
  sendBuffer(res, 200, buf, MIME_TYPES[ext] || 'application/octet-stream');
}

function authenticateActor(req, urlObj, state) {
  const rawKey =
    req.headers['x-api-key'] ||
    (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
      ? req.headers.authorization.slice(7).trim()
      : '') ||
    urlObj.searchParams.get('apiKey') ||
    '';
  if (!rawKey) return null;
  const found = (state.apiKeys || []).find((k) => k.key === rawKey);
  if (!found) return null;
  return {
    id: found.id,
    name: found.name,
    role: found.role,
    memberStateScope: found.memberStateScope || 'ALL',
  };
}

function requireAuth(req, urlObj, state, permission) {
  const actor = authenticateActor(req, urlObj, state);
  if (!actor) {
    const err = new Error('Authentication required (X-API-Key)');
    err.status = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  if (permission && !hasPermission(actor.role, permission)) {
    const err = new Error(`Role "${actor.role}" lacks permission "${permission}"`);
    err.status = 403;
    err.code = 'FORBIDDEN';
    throw err;
  }
  return actor;
}

function extractPortalToken(req) {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
  if (req.headers['x-portal-token']) return String(req.headers['x-portal-token']).trim();
  return '';
}

function createPSRForgeServer(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'psrforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const store = new AtomicStore(dataFile, createSeededState);
  const sseHub = new SseHub();

  async function emitDomainEvent(eventName, payload, memberState = 'ALL') {
    sseHub.broadcast(eventName, payload, memberState);
    const deliveries = await dispatchEvent(store.getState(), eventName, payload, {
      allowLoopback: allowLoopbackWebhooks,
    });
    if (deliveries.length > 0) {
      store.save();
    }
    return deliveries;
  }

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url, 'http://localhost');
      const pathname = urlObj.pathname;
      const method = req.method.toUpperCase();
      const state = store.getState();

      // Static & Public Routes
      if (method === 'GET' && pathname === '/') return serveStaticFile(res, 'index.html');
      if (method === 'GET' && pathname === '/portal') return serveStaticFile(res, 'portal.html');
      if (method === 'GET' && ['/app.js', '/portal.js', '/widget.js', '/styles.css'].includes(pathname)) {
        return serveStaticFile(res, pathname.slice(1));
      }

      if (method === 'GET' && pathname === '/api/health') {
        return sendJson(res, 200, {
          ok: true,
          product: 'PSRForge',
          version: '1.0.0',
          regulation: 'EU 2024/886 (IPR) & PSD3/PSR',
          supervisoryFreeze: Boolean(state.governance && state.governance.supervisoryFreeze),
          psps: state.psps.length,
          vopChecks: state.vopChecks.length,
          transfers: state.transfers.length,
          sanctionsSweeps: state.sanctionsSweeps.length,
          fraudClaims: state.fraudClaims.length,
        });
      }

      if (method === 'GET' && pathname === '/.well-known/psrforge-keys.json') {
        return sendJson(res, 200, getJwks(state));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        return sendJson(res, 200, getPublicPosture(state));
      }

      if (method === 'GET' && pathname === '/api/catalog') {
        return sendJson(res, 200, {
          pspTypes: PSP_TYPES,
          nonWaivableProhibitions: Array.from(NON_WAIVABLE_PROHIBITIONS),
          allowedWaiverTypes: Array.from(ALLOWED_WAIVER_TYPES),
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendBuffer(res, 200, Buffer.from(buildPrometheusMetrics(state), 'utf8'), 'text/plain; version=0.0.4; charset=utf-8');
      }

      // Public stateless validators
      if (method === 'POST' && pathname === '/api/validate/iban') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateIban(body.iban));
      }
      if (method === 'POST' && pathname === '/api/validate/bic') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateBic(body.bic));
      }
      if (method === 'POST' && pathname === '/api/validate/lei') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateLei(body.lei));
      }
      if (method === 'POST' && pathname === '/api/preview/fee-parity') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, evaluateFeeParity(body));
      }
      if (method === 'POST' && pathname === '/api/preview/vop') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, evaluateVopMatch(body));
      }
      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, verifyCertificateOffline(body.certificate, body.expectedPrefix || null, getJwks(state)));
      }

      // External Portal Routes (Salted-Scrypt PIN -> PSXP1 Bearer)
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const session = store.mutate((s) => authenticatePortalInvite(s, body.inviteId, body.pin));
        return sendJson(res, 200, session);
      }

      if (method === 'GET' && pathname === '/api/portal/workspace') {
        const token = extractPortalToken(req);
        const check = verifyPortalToken(state, token);
        if (!check.valid) {
          return sendJson(res, 401, { error: 'Invalid or revoked portal session token', code: check.code });
        }
        const requestedPspId = urlObj.searchParams.get('pspId');
        const workspace = getPortalWorkspace(state, check, requestedPspId);
        return sendJson(res, 200, workspace);
      }

      // SSE Stream
      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, urlObj, state, 'overview:read');
        res.writeHead(200, {
          ...securityHeaders(),
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, actor);
        return;
      }

      // Authenticated Actor Introspection & Overview
      if (method === 'GET' && pathname === '/api/me') {
        const actor = requireAuth(req, urlObj, state, 'overview:read');
        return sendJson(res, 200, { actor });
      }

      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, urlObj, state, 'overview:read');
        return sendJson(res, 200, getOverview(state, actor));
      }

      // PSPs
      if (method === 'GET' && pathname === '/api/psps') {
        const actor = requireAuth(req, urlObj, state, 'psps:read');
        const items = state.psps
          .filter((p) => canAccessMemberState(actor, p.memberState))
          .map((p) => ({ ...p, gate: evaluatePspGate(state, p.id) }));
        return sendJson(res, 200, { psps: items });
      }

      if (method === 'POST' && pathname === '/api/psps') {
        const actor = requireAuth(req, urlObj, state, 'psps:write');
        const body = await readJsonBody(req);
        const psp = store.mutate((s) => registerPsp(s, body, actor));
        await emitDomainEvent('psp.registered', { pspId: psp.id, legalName: psp.legalName, memberState: psp.memberState }, psp.memberState);
        return sendJson(res, 201, { psp });
      }

      const pspFeeMatch = pathname.match(/^\/api\/psps\/([^/]+)\/fee-schedule$/);
      if (method === 'PATCH' && pspFeeMatch) {
        const actor = requireAuth(req, urlObj, state, 'psps:write');
        const body = await readJsonBody(req);
        const psp = store.mutate((s) => updatePspFeeSchedule(s, decodeURIComponent(pspFeeMatch[1]), body, actor));
        await emitDomainEvent('psp.fee_schedule_updated', { pspId: psp.id, feeParityCompliant: psp.feeEvaluation.feeParityCompliant }, psp.memberState);
        return sendJson(res, 200, { psp });
      }

      const pspCertMatch = pathname.match(/^\/api\/psps\/([^/]+)\/certify$/);
      if (method === 'POST' && pspCertMatch) {
        const actor = requireAuth(req, urlObj, state, 'psps:certify');
        const result = store.mutate((s) => certifyPspReadiness(s, decodeURIComponent(pspCertMatch[1]), actor));
        await emitDomainEvent('psp.certified', { pspId: result.psp.id, kid: result.certificate.kid }, result.psp.memberState);
        return sendJson(res, 200, result);
      }

      const pspGateMatch = pathname.match(/^\/api\/psps\/([^/]+)\/psr-gate$/);
      if (method === 'GET' && pspGateMatch) {
        const actor = requireAuth(req, urlObj, state, 'psps:read');
        const pspId = decodeURIComponent(pspGateMatch[1]);
        const gate = evaluatePspGate(state, pspId);
        assertMemberStateAccess(actor, gate.memberState);
        return sendJson(res, 200, gate);
      }

      const pspEbaMatch = pathname.match(/^\/api\/psps\/([^/]+)\/eba-report$/);
      if (method === 'GET' && pspEbaMatch) {
        const actor = requireAuth(req, urlObj, state, 'exports:read');
        const pspId = decodeURIComponent(pspEbaMatch[1]);
        const report = buildEbaAnnualReport(state, pspId);
        if (!report) return sendJson(res, 404, { error: 'PSP not found', code: 'PSP_NOT_FOUND' });
        assertMemberStateAccess(actor, report.psp.memberState);
        return sendJson(res, 200, report);
      }

      const pspDossierMatch = pathname.match(/^\/api\/psps\/([^/]+)\/dossier\.html$/);
      if (method === 'GET' && pspDossierMatch) {
        const actor = requireAuth(req, urlObj, state, 'exports:read');
        const pspId = decodeURIComponent(pspDossierMatch[1]);
        const psp = state.psps.find((p) => p.id === pspId);
        if (!psp) return sendJson(res, 404, { error: 'PSP not found', code: 'PSP_NOT_FOUND' });
        assertMemberStateAccess(actor, psp.memberState);
        const html = buildEbaSupervisoryDossierHtml(state, pspId);
        return sendBuffer(res, 200, Buffer.from(html, 'utf8'), 'text/html; charset=utf-8');
      }

      // EPC VoP Checks
      if (method === 'GET' && pathname === '/api/vop') {
        const actor = requireAuth(req, urlObj, state, 'vop:read');
        const items = state.vopChecks.filter((v) => canAccessMemberState(actor, v.memberState));
        return sendJson(res, 200, { vopChecks: items });
      }

      if (method === 'POST' && pathname === '/api/vop/check') {
        const actor = requireAuth(req, urlObj, state, 'vop:write');
        const body = await readJsonBody(req);
        const result = store.mutate((s) => executeVopCheck(s, body, actor));
        await emitDomainEvent('vop.checked', { vopId: result.vop.id, pspId: result.vop.pspId, outcome: result.vop.outcome }, result.vop.memberState);
        return sendJson(res, 201, result);
      }

      const vopPkgMatch = pathname.match(/^\/api\/vop\/([^/]+)\/epc-package$/);
      if (method === 'GET' && vopPkgMatch) {
        const actor = requireAuth(req, urlObj, state, 'vop:read');
        const vopId = decodeURIComponent(vopPkgMatch[1]);
        const vop = state.vopChecks.find((v) => v.id === vopId);
        if (!vop) return sendJson(res, 404, { error: 'VoP check not found', code: 'VOP_CHECK_NOT_FOUND' });
        assertMemberStateAccess(actor, vop.memberState);
        return sendJson(res, 200, buildEpcVopPackage(state, vopId));
      }

      // 10-Second SEPA Instant Transfers
      if (method === 'GET' && pathname === '/api/transfers') {
        const actor = requireAuth(req, urlObj, state, 'transfers:read');
        const items = state.transfers.filter((t) => canAccessMemberState(actor, t.memberState));
        return sendJson(res, 200, { transfers: items });
      }

      if (method === 'POST' && pathname === '/api/transfers') {
        const actor = requireAuth(req, urlObj, state, 'transfers:write');
        const body = await readJsonBody(req);
        const result = store.mutate((s) => recordInstantTransfer(s, body, actor));
        await emitDomainEvent('transfer.recorded', { transferId: result.transfer.id, pspId: result.transfer.pspId, status: result.transfer.status }, result.transfer.memberState);
        return sendJson(res, 201, result);
      }

      // Art. 5d Daily Sanctions Sweeps
      if (method === 'GET' && pathname === '/api/sanctions-sweeps') {
        const actor = requireAuth(req, urlObj, state, 'sweeps:read');
        const items = state.sanctionsSweeps.filter((s) => canAccessMemberState(actor, s.memberState));
        return sendJson(res, 200, { sweeps: items });
      }

      if (method === 'POST' && pathname === '/api/sanctions-sweeps') {
        const actor = requireAuth(req, urlObj, state, 'sweeps:write');
        const body = await readJsonBody(req);
        const sweep = store.mutate((s) => runDailySanctionsSweep(s, body, actor));
        await emitDomainEvent('sanctions_sweep.executed', { sweepId: sweep.id, pspId: sweep.pspId, hitsDetected: sweep.hitsDetected }, sweep.memberState);
        return sendJson(res, 201, { sweep });
      }

      const sweepCertMatch = pathname.match(/^\/api\/sanctions-sweeps\/([^/]+)\/certify$/);
      if (method === 'POST' && sweepCertMatch) {
        const actor = requireAuth(req, urlObj, state, 'sweeps:certify');
        const result = store.mutate((s) => certifySanctionsSweep(s, decodeURIComponent(sweepCertMatch[1]), actor));
        await emitDomainEvent('sanctions_sweep.certified', { sweepId: result.sweep.id, pspId: result.sweep.pspId }, result.sweep.memberState);
        return sendJson(res, 200, result);
      }

      // PSD3 / PSR APP Fraud Claims
      if (method === 'GET' && pathname === '/api/fraud-claims') {
        const actor = requireAuth(req, urlObj, state, 'fraud:read');
        const items = state.fraudClaims.filter((c) => canAccessMemberState(actor, c.memberState));
        return sendJson(res, 200, { fraudClaims: items });
      }

      if (method === 'POST' && pathname === '/api/fraud-claims') {
        const actor = requireAuth(req, urlObj, state, 'fraud:write');
        const body = await readJsonBody(req);
        const claim = store.mutate((s) => submitAppFraudClaim(s, body, actor));
        await emitDomainEvent('fraud_claim.submitted', { claimId: claim.id, pspId: claim.pspId, liabilityParty: claim.liabilityParty }, claim.memberState);
        return sendJson(res, 201, { claim });
      }

      const fraudDecideMatch = pathname.match(/^\/api\/fraud-claims\/([^/]+)\/decide$/);
      if (method === 'POST' && fraudDecideMatch) {
        const actor = requireAuth(req, urlObj, state, 'fraud:approve');
        const body = await readJsonBody(req);
        const result = store.mutate((s) => decideAppFraudClaim(s, decodeURIComponent(fraudDecideMatch[1]), body, actor));
        await emitDomainEvent('fraud_claim.decided', { claimId: result.claim.id, status: result.claim.status }, result.claim.memberState);
        return sendJson(res, 200, result);
      }

      // Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, urlObj, state, 'waivers:read');
        const items = state.waivers.filter((w) => canAccessMemberState(actor, w.memberState));
        return sendJson(res, 200, { waivers: items });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, urlObj, state, 'waivers:write');
        const body = await readJsonBody(req);
        const waiver = store.mutate((s) => requestWaiver(s, body, actor));
        return sendJson(res, 201, { waiver });
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        const actor = requireAuth(req, urlObj, state, 'waivers:approve');
        const result = store.mutate((s) => approveWaiver(s, decodeURIComponent(waiverApproveMatch[1]), actor));
        return sendJson(res, 200, result);
      }

      // Governance: Supervisory Freeze, Posture Radar, Key Rotation
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, urlObj, state, 'governance:freeze');
        const body = await readJsonBody(req);
        const gov = store.mutate((s) => setSupervisoryFreeze(s, body.frozen, body.reason, actor));
        await emitDomainEvent('governance.freeze_toggled', gov, 'ALL');
        return sendJson(res, 200, { governance: gov });
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, urlObj, state, 'radar:run');
        const body = await readJsonBody(req);
        const result = store.mutate((s) => runPostureRadar(s, actor, { force: Boolean(body.force) }));
        await emitDomainEvent('radar.completed', { postureScorePct: result.radar.postureScorePct }, 'ALL');
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, urlObj, state, 'keys:rotate');
        const rotated = store.mutate((s) => {
          const r = rotateSigningKeys(s);
          appendAudit(s, 'SIGNING_KEY_ROTATED', actor, { activeKid: r.activeKid, totalKeys: r.totalKeys });
          return r;
        });
        return sendJson(res, 200, rotated);
      }

      // Portal Admin Invites
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, urlObj, state, 'portal:admin');
        const invites = (state.portalInvites || [])
          .filter((i) => canAccessMemberState(actor, i.memberState))
          .map((i) => ({
            id: i.id,
            pspId: i.pspId,
            memberState: i.memberState,
            externalRole: i.externalRole,
            recipientName: i.recipientName,
            status: i.status,
            createdAt: i.createdAt,
          }));
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, urlObj, state, 'portal:admin');
        const body = await readJsonBody(req);
        const invite = store.mutate((s) => createPortalInvite(s, body, actor));
        return sendJson(res, 201, { invite });
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        const actor = requireAuth(req, urlObj, state, 'portal:admin');
        const body = await readJsonBody(req);
        const result = store.mutate((s) => revokePortalTokenOrInvite(s, body, actor));
        return sendJson(res, 200, result);
      }

      // 7-Year AES-256-GCM AAD Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, urlObj, state, 'vault:read');
        const vault = ensureVault(state);
        const docs = vault.documents
          .filter((d) => canAccessMemberState(actor, d.memberState))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, { kekVersion: vault.kekVersion, documents: docs });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, urlObj, state, 'vault:write');
        const body = await readJsonBody(req);
        let memberState = body.memberState;
        if (!memberState && body.pspId) {
          const psp = state.psps.find((p) => p.id === body.pspId);
          if (psp) memberState = psp.memberState;
        }
        memberState = String(memberState || 'DE').toUpperCase();
        assertMemberStateAccess(actor, memberState);
        const doc = store.mutate((s) => storeVaultDocument(s, { ...body, memberState }, actor));
        return sendJson(res, 201, { document: doc });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, urlObj, state, 'vault:rotate');
        const resRot = store.mutate((s) => rotateVaultKek(s, actor));
        return sendJson(res, 200, resRot);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'GET' && vaultDecryptMatch) {
        const actor = requireAuth(req, urlObj, state, 'vault:decrypt');
        const docId = decodeURIComponent(vaultDecryptMatch[1]);
        const target = ensureVault(state).documents.find((d) => d.id === docId);
        if (target) assertMemberStateAccess(actor, target.memberState);
        const doc = store.mutate((s) => decryptVaultDocument(s, docId, actor));
        return sendJson(res, 200, { document: doc });
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, urlObj, state, 'vault:hold');
        const docId = decodeURIComponent(vaultHoldMatch[1]);
        const target = ensureVault(state).documents.find((d) => d.id === docId);
        if (target) assertMemberStateAccess(actor, target.memberState);
        const body = await readJsonBody(req);
        const doc = store.mutate((s) => setLegalHold(s, docId, body.legalHold, body.reason, actor));
        return sendJson(res, 200, { document: doc });
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, urlObj, state, 'vault:shred');
        const docId = decodeURIComponent(vaultShredMatch[1]);
        const target = ensureVault(state).documents.find((d) => d.id === docId);
        if (target) assertMemberStateAccess(actor, target.memberState);
        const body = await readJsonBody(req);
        const doc = store.mutate((s) => shredVaultDocument(s, docId, actor, { bypassRetention: Boolean(body.bypassRetention) }));
        return sendJson(res, 200, { document: doc });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, urlObj, state, 'webhooks:read');
        return sendJson(res, 200, {
          webhooks: (state.webhooks || []).map((w) => ({
            id: w.id,
            name: w.name,
            url: w.url,
            events: w.events,
            active: w.active,
            createdAt: w.createdAt,
            previousSecretExpiresAt: w.previousSecretExpiresAt,
          })),
          deliveries: (state.webhookDeliveries || []).slice(-30),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, urlObj, state, 'webhooks:write');
        const body = await readJsonBody(req);
        const ep = store.mutate((s) => createWebhookEndpoint(s, body, actor, { allowLoopback: allowLoopbackWebhooks }));
        return sendJson(res, 201, { webhook: ep });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, urlObj, state, 'webhooks:write');
        const body = await readJsonBody(req);
        const rotated = store.mutate((s) => rotateWebhookSecret(s, decodeURIComponent(whRotateMatch[1]), actor, body.graceSeconds));
        return sendJson(res, 200, rotated);
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(req, urlObj, state, 'webhooks:write');
        const replayed = await replayDelivery(state, decodeURIComponent(whReplayMatch[1]), actor, {
          allowLoopback: allowLoopbackWebhooks,
        });
        store.save();
        return sendJson(res, 200, { delivery: replayed });
      }

      // Exports (UTF-8 BOM CSV) & Audit
      if (method === 'GET' && pathname === '/api/exports/psps.csv') {
        const actor = requireAuth(req, urlObj, state, 'exports:read');
        return sendBuffer(res, 200, exportPspsCsv(state, actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="psrforge-psps.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/vop.csv') {
        const actor = requireAuth(req, urlObj, state, 'exports:read');
        return sendBuffer(res, 200, exportVopCsv(state, actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="psrforge-vop.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/transfers.csv') {
        const actor = requireAuth(req, urlObj, state, 'exports:read');
        return sendBuffer(res, 200, exportTransfersCsv(state, actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="psrforge-transfers.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/fraud.csv') {
        const actor = requireAuth(req, urlObj, state, 'exports:read');
        return sendBuffer(res, 200, exportFraudCsv(state, actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="psrforge-fraud.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        const actor = requireAuth(req, urlObj, state, 'exports:read');
        return sendBuffer(res, 200, exportAuditCsv(state, actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="psrforge-audit.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        requireAuth(req, urlObj, state, 'audit:read');
        return sendJson(res, 200, verifyAuditChain(state.auditLog));
      }

      if (method === 'GET' && pathname === '/api/audit/forensic-bundle') {
        requireAuth(req, urlObj, state, 'audit:read');
        return sendJson(res, 200, buildForensicBundle(state));
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      const payload = { error: err.message || 'Internal server error', code: err.code || 'INTERNAL_ERROR' };
      if (err.retryAfterSeconds) payload.retryAfterSeconds = err.retryAfterSeconds;
      sendJson(res, status, payload);
    }
  });

  server.on('close', () => {
    sseHub.closeAll();
  });
  server.psrStore = store;
  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3099);
  const host = process.env.HOST || '127.0.0.1';
  const srv = createPSRForgeServer();
  srv.listen(port, host, () => {
    console.log(`PSRForge listening on http://${host}:${port}`);
  });
}

module.exports = { createPSRForgeServer };
