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
  CASP_SERVICES,
  NON_WAIVABLE_PROHIBITIONS,
  ALLOWED_WAIVER_TYPES,
  WHITEPAPER_SECTIONS,
  validateLei,
  validateDti,
  evaluateCaspPrudential,
  evaluateTokenReserve,
  validateWhitepaper,
  evaluateTravelRuleTransfer,
} = require('./mica-engine');
const {
  registerCasp,
  updateCaspPrudential,
  certifyCaspAuthorization,
  createTokenReserve,
  updateTokenReserve,
  attestTokenReserve,
  createWhitepaper,
  approveWhitepaper,
  createTravelRuleTransfer,
  verifyTransferSelfHostedProof,
  requestWaiver,
  approveWaiver,
  setSupervisoryFreeze,
  evaluateCaspMicaGate,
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
  exportCaspsCsv,
  exportReservesCsv,
  exportTransfersCsv,
  exportAuditCsv,
  buildIvms101Payload,
  buildEsmaWhitepaperPackage,
  buildNcaSupervisoryDossierHtml,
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

function createMiCAForgeServer(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'micaforge-state.json');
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
          product: 'MiCAForge',
          version: '1.0.0',
          regulation: 'EU 2023/1114 (MiCA) & EU 2023/1113 (TFR)',
          supervisoryFreeze: state.governance.supervisoryFreeze,
          casps: state.casps.length,
          reserves: state.reserves.length,
          whitepapers: state.whitepapers.length,
          transfers: state.transfers.length,
        });
      }

      if (method === 'GET' && pathname === '/.well-known/micaforge-keys.json') {
        return sendJson(res, 200, getJwks(state));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        return sendJson(res, 200, getPublicPosture(state));
      }

      if (method === 'GET' && pathname === '/metrics') {
        const text = buildPrometheusMetrics(state);
        return sendBuffer(res, 200, Buffer.from(text, 'utf8'), 'text/plain; version=0.0.4; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/reference/catalog') {
        return sendJson(res, 200, {
          services: Object.values(CASP_SERVICES),
          whitepaperSections: WHITEPAPER_SECTIONS,
          allowedWaiverTypes: Array.from(ALLOWED_WAIVER_TYPES),
          nonWaivableProhibitions: Array.from(NON_WAIVABLE_PROHIBITIONS),
        });
      }

      // Pure offline-capable preview/validator endpoints (no auth mutation)
      if (method === 'POST' && pathname === '/api/validate/lei') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateLei(body.lei));
      }
      if (method === 'POST' && pathname === '/api/validate/dti') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateDti(body.dti));
      }
      if (method === 'POST' && pathname === '/api/validate/prudential') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, evaluateCaspPrudential(body));
      }
      if (method === 'POST' && pathname === '/api/validate/reserve') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, evaluateTokenReserve(body));
      }
      if (method === 'POST' && pathname === '/api/validate/whitepaper') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateWhitepaper(body));
      }
      if (method === 'POST' && pathname === '/api/validate/tfr') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, evaluateTravelRuleTransfer(body));
      }
      if (method === 'POST' && pathname === '/api/verify-certificate') {
        const body = await readJsonBody(req);
        const result = verifyCertificateOffline(body.certificate, body.expectedPrefix || null, getJwks(state));
        return sendJson(res, 200, result);
      }

      // External Zero-Leakage Portal Endpoints
      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const session = store.mutate((s) => authenticatePortalInvite(s, body.inviteId, body.pin));
        return sendJson(res, 200, session);
      }
      if (method === 'GET' && pathname === '/api/portal/workspace') {
        const token = extractPortalToken(req);
        const check = verifyPortalToken(state, token);
        if (!check.valid) {
          return sendJson(res, 401, { error: 'Invalid or revoked portal token', code: check.code });
        }
        const requestedCaspId = urlObj.searchParams.get('caspId');
        const workspace = getPortalWorkspace(state, check.payload, requestedCaspId);
        return sendJson(res, 200, workspace);
      }

      // Live SSE Stream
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

      // Actor Identity & Overview
      if (method === 'GET' && pathname === '/api/me') {
        const actor = requireAuth(req, urlObj, state, 'overview:read');
        return sendJson(res, 200, { actor });
      }
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, urlObj, state, 'overview:read');
        return sendJson(res, 200, getOverview(state, actor));
      }

      // CASPs & Prudential Own-Funds
      if (method === 'GET' && pathname === '/api/casps') {
        const actor = requireAuth(req, urlObj, state, 'casps:read');
        const casps = state.casps.filter((c) => canAccessMemberState(actor, c.memberState));
        return sendJson(res, 200, { casps });
      }
      if (method === 'POST' && pathname === '/api/casps') {
        const actor = requireAuth(req, urlObj, state, 'casps:write');
        const body = await readJsonBody(req);
        const casp = store.mutate((s) => registerCasp(s, body, actor));
        await emitDomainEvent('casp.registered', { caspId: casp.id, lei: casp.lei, memberState: casp.memberState }, casp.memberState);
        return sendJson(res, 201, { casp });
      }

      const caspMatch = pathname.match(/^\/api\/casps\/([^/]+)$/);
      if (caspMatch && method === 'GET') {
        const actor = requireAuth(req, urlObj, state, 'casps:read');
        const casp = state.casps.find((c) => c.id === caspMatch[1]);
        if (!casp) return sendJson(res, 404, { error: 'CASP not found', code: 'CASP_NOT_FOUND' });
        if (!canAccessMemberState(actor, casp.memberState)) {
          return sendJson(res, 403, { error: 'Member State scope forbidden', code: 'MEMBER_STATE_FORBIDDEN' });
        }
        return sendJson(res, 200, { casp, gate: evaluateCaspMicaGate(state, casp.id) });
      }
      if (caspMatch && method === 'PATCH') {
        const actor = requireAuth(req, urlObj, state, 'casps:write');
        const body = await readJsonBody(req);
        const casp = store.mutate((s) => updateCaspPrudential(s, caspMatch[1], body, actor));
        await emitDomainEvent('casp.updated', { caspId: casp.id, prudentialCompliant: casp.prudential.prudentialCompliant }, casp.memberState);
        return sendJson(res, 200, { casp });
      }

      const caspCertMatch = pathname.match(/^\/api\/casps\/([^/]+)\/certify$/);
      if (caspCertMatch && method === 'POST') {
        const actor = requireAuth(req, urlObj, state, 'casps:certify');
        const result = store.mutate((s) => certifyCaspAuthorization(s, caspCertMatch[1], actor));
        await emitDomainEvent('casp.certified', { caspId: result.casp.id, certificate: result.certificate }, result.casp.memberState);
        return sendJson(res, 200, result);
      }

      const caspGateMatch = pathname.match(/^\/api\/casps\/([^/]+)\/mica-gate$/);
      if (caspGateMatch && method === 'GET') {
        const actor = requireAuth(req, urlObj, state, 'casps:read');
        const casp = state.casps.find((c) => c.id === caspGateMatch[1]);
        if (!casp) return sendJson(res, 404, { error: 'CASP not found', code: 'CASP_NOT_FOUND' });
        if (!canAccessMemberState(actor, casp.memberState)) {
          return sendJson(res, 403, { error: 'Member State scope forbidden', code: 'MEMBER_STATE_FORBIDDEN' });
        }
        const gate = evaluateCaspMicaGate(state, casp.id);
        return sendJson(res, 200, gate);
      }

      const caspDossierMatch = pathname.match(/^\/api\/casps\/([^/]+)\/dossier\.html$/);
      if (caspDossierMatch && method === 'GET') {
        const actor = requireAuth(req, urlObj, state, 'exports:read');
        const casp = state.casps.find((c) => c.id === caspDossierMatch[1]);
        if (!casp) return sendJson(res, 404, { error: 'CASP not found', code: 'CASP_NOT_FOUND' });
        if (!canAccessMemberState(actor, casp.memberState)) {
          return sendJson(res, 403, { error: 'Member State scope forbidden', code: 'MEMBER_STATE_FORBIDDEN' });
        }
        const html = buildNcaSupervisoryDossierHtml(state, casp);
        return sendBuffer(res, 200, Buffer.from(html, 'utf8'), 'text/html; charset=utf-8');
      }

      // EMT / ART Stablecoin Reserves
      if (method === 'GET' && pathname === '/api/reserves') {
        const actor = requireAuth(req, urlObj, state, 'reserves:read');
        const reserves = state.reserves.filter((r) => canAccessMemberState(actor, r.memberState));
        return sendJson(res, 200, { reserves });
      }
      if (method === 'POST' && pathname === '/api/reserves') {
        const actor = requireAuth(req, urlObj, state, 'reserves:write');
        const body = await readJsonBody(req);
        const reserve = store.mutate((s) => createTokenReserve(s, body, actor));
        await emitDomainEvent('reserve.created', { reserveId: reserve.id, tokenSymbol: reserve.tokenSymbol, compliant: reserve.evaluation.compliant }, reserve.memberState);
        return sendJson(res, 201, { reserve });
      }
      const resPatchMatch = pathname.match(/^\/api\/reserves\/([^/]+)$/);
      if (resPatchMatch && method === 'PATCH') {
        const actor = requireAuth(req, urlObj, state, 'reserves:write');
        const body = await readJsonBody(req);
        const reserve = store.mutate((s) => updateTokenReserve(s, resPatchMatch[1], body, actor));
        await emitDomainEvent('reserve.updated', { reserveId: reserve.id, compliant: reserve.evaluation.compliant }, reserve.memberState);
        return sendJson(res, 200, { reserve });
      }
      const resAttestMatch = pathname.match(/^\/api\/reserves\/([^/]+)\/attest$/);
      if (resAttestMatch && method === 'POST') {
        const actor = requireAuth(req, urlObj, state, 'reserves:attest');
        const result = store.mutate((s) => attestTokenReserve(s, resAttestMatch[1], actor));
        await emitDomainEvent('reserve.attested', { reserveId: result.reserve.id, certificate: result.certificate }, result.reserve.memberState);
        return sendJson(res, 200, result);
      }

      // Crypto-Asset Whitepapers
      if (method === 'GET' && pathname === '/api/whitepapers') {
        const actor = requireAuth(req, urlObj, state, 'whitepapers:read');
        const whitepapers = state.whitepapers.filter((w) => canAccessMemberState(actor, w.memberState));
        return sendJson(res, 200, { whitepapers });
      }
      if (method === 'POST' && pathname === '/api/whitepapers') {
        const actor = requireAuth(req, urlObj, state, 'whitepapers:write');
        const body = await readJsonBody(req);
        const whitepaper = store.mutate((s) => createWhitepaper(s, body, actor));
        await emitDomainEvent('whitepaper.created', { whitepaperId: whitepaper.id, tokenSymbol: whitepaper.tokenSymbol }, whitepaper.memberState);
        return sendJson(res, 201, { whitepaper });
      }
      const wpApproveMatch = pathname.match(/^\/api\/whitepapers\/([^/]+)\/approve$/);
      if (wpApproveMatch && method === 'POST') {
        const actor = requireAuth(req, urlObj, state, 'whitepapers:approve');
        const result = store.mutate((s) => approveWhitepaper(s, wpApproveMatch[1], actor));
        await emitDomainEvent('whitepaper.approved', { whitepaperId: result.whitepaper.id, certificate: result.certificate }, result.whitepaper.memberState);
        return sendJson(res, 200, result);
      }
      const wpEsmaMatch = pathname.match(/^\/api\/whitepapers\/([^/]+)\/esma\.json$/);
      if (wpEsmaMatch && method === 'GET') {
        const actor = requireAuth(req, urlObj, state, 'exports:read');
        const wp = state.whitepapers.find((w) => w.id === wpEsmaMatch[1]);
        if (!wp) return sendJson(res, 404, { error: 'Whitepaper not found', code: 'WHITEPAPER_NOT_FOUND' });
        if (!canAccessMemberState(actor, wp.memberState)) {
          return sendJson(res, 403, { error: 'Member State scope forbidden', code: 'MEMBER_STATE_FORBIDDEN' });
        }
        return sendJson(res, 200, buildEsmaWhitepaperPackage(wp));
      }

      // EU TFR (2023/1113) Travel Rule IVMS-101 Transfers
      if (method === 'GET' && pathname === '/api/transfers') {
        const actor = requireAuth(req, urlObj, state, 'transfers:read');
        const transfers = state.transfers.filter((t) => canAccessMemberState(actor, t.memberState));
        return sendJson(res, 200, { transfers });
      }
      if (method === 'POST' && pathname === '/api/transfers') {
        const actor = requireAuth(req, urlObj, state, 'transfers:write');
        const body = await readJsonBody(req);
        const transfer = store.mutate((s) => createTravelRuleTransfer(s, body, actor));
        await emitDomainEvent('transfer.recorded', { transferId: transfer.id, decision: transfer.evaluation.decision }, transfer.memberState);
        return sendJson(res, 201, { transfer });
      }
      const txProofMatch = pathname.match(/^\/api\/transfers\/([^/]+)\/verify-proof$/);
      if (txProofMatch && method === 'POST') {
        const actor = requireAuth(req, urlObj, state, 'transfers:certify');
        const body = await readJsonBody(req);
        const transfer = store.mutate((s) => verifyTransferSelfHostedProof(s, txProofMatch[1], body, actor));
        await emitDomainEvent('transfer.proof_verified', { transferId: transfer.id, decision: transfer.evaluation.decision }, transfer.memberState);
        return sendJson(res, 200, { transfer });
      }
      const txIvmsMatch = pathname.match(/^\/api\/transfers\/([^/]+)\/ivms101\.json$/);
      if (txIvmsMatch && method === 'GET') {
        const actor = requireAuth(req, urlObj, state, 'exports:read');
        const tx = state.transfers.find((t) => t.id === txIvmsMatch[1]);
        if (!tx) return sendJson(res, 404, { error: 'Transfer not found', code: 'TRANSFER_NOT_FOUND' });
        if (!canAccessMemberState(actor, tx.memberState)) {
          return sendJson(res, 403, { error: 'Member State scope forbidden', code: 'MEMBER_STATE_FORBIDDEN' });
        }
        return sendJson(res, 200, buildIvms101Payload(tx));
      }

      // Dual-Control Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, urlObj, state, 'waivers:read');
        const waivers = state.waivers.filter((w) => canAccessMemberState(actor, w.memberState));
        return sendJson(res, 200, { waivers });
      }
      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, urlObj, state, 'waivers:write');
        const body = await readJsonBody(req);
        const waiver = store.mutate((s) => requestWaiver(s, body, actor));
        await emitDomainEvent('waiver.requested', { waiverId: waiver.id, waiverType: waiver.waiverType }, waiver.memberState);
        return sendJson(res, 201, { waiver });
      }
      const wvrApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (wvrApproveMatch && method === 'POST') {
        const actor = requireAuth(req, urlObj, state, 'waivers:approve');
        const result = store.mutate((s) => approveWaiver(s, wvrApproveMatch[1], actor));
        await emitDomainEvent('waiver.approved', { waiverId: result.waiver.id, certificate: result.certificate }, result.waiver.memberState);
        return sendJson(res, 200, result);
      }

      // Governance: Freeze, Radar, Key Rotation
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, urlObj, state, 'governance:freeze');
        const body = await readJsonBody(req);
        const gov = store.mutate((s) => setSupervisoryFreeze(s, Boolean(body.active), body.reason, actor));
        await emitDomainEvent('governance.freeze', { active: gov.supervisoryFreeze, reason: gov.freezeReason }, 'ALL');
        return sendJson(res, 200, { governance: gov });
      }
      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, urlObj, state, 'radar:run');
        const result = store.mutate((s) => runPostureRadar(s, actor));
        await emitDomainEvent('radar.completed', { radarId: result.id, postureScorePct: result.postureScorePct }, 'ALL');
        return sendJson(res, 200, result);
      }
      if (method === 'POST' && pathname === '/api/security/rotate-keys') {
        const actor = requireAuth(req, urlObj, state, 'keys:rotate');
        const rotated = store.mutate((s) => {
          const r = rotateSigningKeys(s);
          appendAudit(s, 'ED25519_JWKS_ROTATED', actor, { activeKid: r.activeKid, totalKeys: r.totalKeys });
          return r;
        });
        return sendJson(res, 200, rotated);
      }

      // 5-Year MiCA Statutory AES-256-GCM AAD Vault
      if (method === 'GET' && pathname === '/api/vault/documents') {
        const actor = requireAuth(req, urlObj, state, 'vault:read');
        const vault = ensureVault(state);
        const documents = vault.documents
          .filter((d) => canAccessMemberState(actor, d.memberState))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, { kekVersion: vault.kekVersion, documents });
      }
      if (method === 'POST' && pathname === '/api/vault/documents') {
        const actor = requireAuth(req, urlObj, state, 'vault:write');
        const body = await readJsonBody(req);
        if (body.memberState && !canAccessMemberState(actor, body.memberState)) {
          return sendJson(res, 403, { error: 'Member State scope forbidden', code: 'MEMBER_STATE_FORBIDDEN' });
        }
        const doc = store.mutate((s) => storeVaultDocument(s, body, actor));
        return sendJson(res, 201, { document: doc });
      }
      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, urlObj, state, 'vault:rotate');
        const resRot = store.mutate((s) => rotateVaultKek(s, actor));
        return sendJson(res, 200, resRot);
      }
      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/decrypt$/);
      if (vaultDecryptMatch && method === 'POST') {
        const actor = requireAuth(req, urlObj, state, 'vault:decrypt');
        const vault = ensureVault(state);
        const existing = vault.documents.find((d) => d.id === vaultDecryptMatch[1]);
        if (existing && !canAccessMemberState(actor, existing.memberState)) {
          return sendJson(res, 403, { error: 'Member State scope forbidden', code: 'MEMBER_STATE_FORBIDDEN' });
        }
        const decrypted = store.mutate((s) => decryptVaultDocument(s, vaultDecryptMatch[1], actor));
        return sendJson(res, 200, { document: decrypted });
      }
      const vaultHoldMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/legal-hold$/);
      if (vaultHoldMatch && method === 'POST') {
        const actor = requireAuth(req, urlObj, state, 'vault:hold');
        const body = await readJsonBody(req);
        const updated = store.mutate((s) => setLegalHold(s, vaultHoldMatch[1], Boolean(body.hold), body.reason, actor));
        return sendJson(res, 200, { document: updated });
      }
      const vaultShredMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/shred$/);
      if (vaultShredMatch && method === 'POST') {
        const actor = requireAuth(req, urlObj, state, 'vault:shred');
        const body = await readJsonBody(req);
        const shredded = store.mutate((s) =>
          shredVaultDocument(s, vaultShredMatch[1], actor, { bypassRetention: Boolean(body.bypassRetention) })
        );
        return sendJson(res, 200, { document: shredded });
      }

      // Portal Invite Admin
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, urlObj, state, 'portal:admin');
        const invites = (state.portalInvites || [])
          .filter((i) => canAccessMemberState(actor, i.memberState))
          .map((i) => ({
            id: i.id,
            caspId: i.caspId,
            memberState: i.memberState,
            portalRole: i.portalRole,
            recipientName: i.recipientName,
            organization: i.organization,
            status: i.status,
            createdAt: i.createdAt,
            revokedAt: i.revokedAt,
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

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, urlObj, state, 'webhooks:read');
        const endpoints = (state.webhooks || []).map((w) => ({
          id: w.id,
          name: w.name,
          url: w.url,
          events: w.events,
          active: w.active,
          previousSecretExpiresAt: w.previousSecretExpiresAt,
          createdAt: w.createdAt,
        }));
        return sendJson(res, 200, { webhooks: endpoints, deliveries: state.webhookDeliveries || [] });
      }
      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, urlObj, state, 'webhooks:write');
        const body = await readJsonBody(req);
        const ep = store.mutate((s) =>
          createWebhookEndpoint(s, body, actor, { allowLoopback: allowLoopbackWebhooks })
        );
        return sendJson(res, 201, { webhook: ep });
      }
      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (whRotateMatch && method === 'POST') {
        const actor = requireAuth(req, urlObj, state, 'webhooks:write');
        const body = await readJsonBody(req);
        const rotated = store.mutate((s) =>
          rotateWebhookSecret(s, whRotateMatch[1], actor, body.graceSeconds || 3600)
        );
        return sendJson(res, 200, rotated);
      }
      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (whReplayMatch && method === 'POST') {
        const actor = requireAuth(req, urlObj, state, 'webhooks:write');
        const delivery = await replayDelivery(state, whReplayMatch[1], actor, {
          allowLoopback: allowLoopbackWebhooks,
        });
        store.save();
        return sendJson(res, 200, { delivery });
      }

      // CSV, Audit & Forensic Exports
      if (method === 'GET' && pathname === '/api/exports/casps.csv') {
        const actor = requireAuth(req, urlObj, state, 'exports:read');
        return sendBuffer(res, 200, exportCaspsCsv(state, actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="micaforge-casps.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/reserves.csv') {
        const actor = requireAuth(req, urlObj, state, 'exports:read');
        return sendBuffer(res, 200, exportReservesCsv(state, actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="micaforge-reserves.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/transfers.csv') {
        const actor = requireAuth(req, urlObj, state, 'exports:read');
        return sendBuffer(res, 200, exportTransfersCsv(state, actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="micaforge-transfers.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        const actor = requireAuth(req, urlObj, state, 'exports:read');
        return sendBuffer(res, 200, exportAuditCsv(state, actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="micaforge-audit.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/audit/verify') {
        requireAuth(req, urlObj, state, 'audit:read');
        return sendJson(res, 200, verifyAuditChain(state.auditLog));
      }
      if (method === 'GET' && pathname === '/api/exports/forensic-bundle.json') {
        requireAuth(req, urlObj, state, 'exports:read');
        return sendJson(res, 200, buildForensicBundle(state));
      }

      return sendJson(res, 404, { error: `Route ${method} ${pathname} not found`, code: 'ROUTE_NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      const payload = {
        error: err.message || 'Internal server error',
        code: err.code || 'INTERNAL_ERROR',
      };
      if (err.retryAfterSeconds !== undefined) {
        payload.retryAfterSeconds = err.retryAfterSeconds;
      }
      const extra = err.retryAfterSeconds !== undefined ? { 'Retry-After': String(err.retryAfterSeconds) } : {};
      sendJson(res, status, payload, extra);
    }
  });

  server.micaStore = store;
  server.micaSseHub = sseHub;
  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3098);
  const host = process.env.HOST || '127.0.0.1';
  const server = createMiCAForgeServer();
  server.listen(port, host, () => {
    console.log(`MiCAForge EU 2023/1114 & TFR 2023/1113 Studio listening on http://${host}:${port}`);
  });
}

module.exports = { createMiCAForgeServer };
