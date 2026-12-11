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
  MANDATORY_SECTORS,
  PURPOSE_PROFILES,
  ATTRIBUTE_CATALOG,
  QTSP_SERVICE_TYPES,
  NON_WAIVABLE_PROHIBITIONS,
  ALLOWED_WAIVER_TYPES,
  validateLei,
  validateEudiRpId,
  classifyMandatoryAcceptance,
  lintPurposeAttributes,
} = require('./eidas-engine');
const {
  assertMemberStateAccess,
  registerRelyingParty,
  updateRelyingPartyPolicy,
  certifyRelyingParty,
  registerQtsp,
  updateQtspStatus,
  certifyQtspLotl,
  verifyWalletPresentation,
  recordQesValidation,
  reportIncident,
  closeIncident,
  requestWaiver,
  approveWaiver,
  setSupervisoryFreeze,
  evaluateRpGate,
  runPostureRadar,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalTokenOrInvite,
  getPortalWorkspace,
  addPortalNote,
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
  exportRpsCsv,
  exportVerificationsCsv,
  exportQtspsCsv,
  exportQesCsv,
  exportAuditCsv,
  buildArt5bRpRegistryPackage,
  buildEtsiLotlSnapshot,
  buildSupervisoryDossierHtml,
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
    const err = new Error('Authentication required: provide X-API-Key');
    err.status = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  if (permission && !hasPermission(actor.role, permission)) {
    const err = new Error(`Forbidden: role ${actor.role} lacks permission ${permission}`);
    err.status = 403;
    err.code = 'FORBIDDEN';
    throw err;
  }
  return actor;
}

function extractPortalToken(req, urlObj) {
  return (
    req.headers['x-portal-token'] ||
    (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
      ? req.headers.authorization.slice(7).trim()
      : '') ||
    urlObj.searchParams.get('token') ||
    ''
  );
}

function createApp(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'eidasforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks || process.env.EIDASFORGE_ALLOW_LOOPBACK_WEBHOOKS === '1');
  const store = new AtomicStore(dataFile, createSeededState);
  const sseHub = new SseHub();

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // Public static routes
      if (method === 'GET' && pathname === '/') return serveStaticFile(res, 'index.html');
      if (method === 'GET' && pathname === '/portal') return serveStaticFile(res, 'portal.html');
      if (method === 'GET' && ['/app.js', '/portal.js', '/widget.js', '/styles.css'].includes(pathname)) {
        return serveStaticFile(res, pathname.slice(1));
      }

      // Public telemetry, JWKS & health
      if (method === 'GET' && pathname === '/api/health') {
        const st = store.getState();
        return sendJson(res, 200, {
          ok: true,
          product: 'eIDASForge',
          version: '1.0.0',
          regulation: 'EU eIDAS 2.0 (EU 2024/1183)',
          supervisoryFreeze: Boolean(st.governance && st.governance.supervisoryFreeze),
          rps: (st.relyingParties || []).length,
          qtsps: (st.qtsps || []).length,
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(store.getState()));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        return sendJson(res, 200, getPublicPosture(store.getState()));
      }

      if (method === 'GET' && pathname === '/metrics') {
        const body = buildPrometheusMetrics(store.getState());
        return sendBuffer(res, 200, Buffer.from(body, 'utf8'), 'text/plain; version=0.0.4; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/catalog') {
        return sendJson(res, 200, {
          sectors: MANDATORY_SECTORS,
          purposes: Object.fromEntries(
            Object.entries(PURPOSE_PROFILES).map(([k, v]) => [k, { allowed: Array.from(v.allowed), requiresPseudonymSupport: v.requiresPseudonymSupport, minLoa: v.minLoa }])
          ),
          attributes: ATTRIBUTE_CATALOG,
          qtspServiceTypes: Array.from(QTSP_SERVICE_TYPES),
          nonWaivableProhibitions: Array.from(NON_WAIVABLE_PROHIBITIONS),
          allowedWaiverTypes: Array.from(ALLOWED_WAIVER_TYPES),
        });
      }

      // External Portal Auth & Workspace (Zero-Leakage)
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const session = store.mutate((st) => authenticatePortalInvite(st, body.inviteId, body.pin));
        return sendJson(res, 200, session);
      }

      if (method === 'GET' && pathname === '/api/portal/workspace') {
        const token = extractPortalToken(req, urlObj);
        const verified = verifyPortalToken(store.getState(), token);
        if (!verified.valid) {
          return sendJson(res, 401, { error: 'External portal authentication failed', code: verified.code });
        }
        const requestedRpId = urlObj.searchParams.get('rpId') || null;
        const workspace = getPortalWorkspace(store.getState(), verified.payload, requestedRpId);
        return sendJson(res, 200, workspace);
      }

      if (method === 'POST' && pathname === '/api/portal/notes') {
        const token = extractPortalToken(req, urlObj);
        const verified = verifyPortalToken(store.getState(), token);
        if (!verified.valid) {
          return sendJson(res, 401, { error: 'External portal authentication failed', code: verified.code });
        }
        const body = await readJsonBody(req);
        const note = store.mutate((st) => addPortalNote(st, verified.payload, body.message));
        return sendJson(res, 201, note);
      }

      // Authenticated SSE live event stream
      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, urlObj, store.getState(), 'overview:read');
        res.writeHead(200, {
          ...securityHeaders(),
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, actor);
        return;
      }

      // Overview & Validators
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, urlObj, store.getState(), 'overview:read');
        return sendJson(res, 200, getOverview(store.getState(), actor));
      }

      if (method === 'POST' && pathname === '/api/validators/lei') {
        requireAuth(req, urlObj, store.getState(), 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateLei(body.lei));
      }

      if (method === 'POST' && pathname === '/api/validators/rp-id') {
        requireAuth(req, urlObj, store.getState(), 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateEudiRpId(body.eudiRpId));
      }

      if (method === 'POST' && pathname === '/api/validators/purpose-lint') {
        requireAuth(req, urlObj, store.getState(), 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, {
          sectorClassification: classifyMandatoryAcceptance(body),
          purposeLint: lintPurposeAttributes(body),
        });
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        requireAuth(req, urlObj, store.getState(), 'overview:read');
        const body = await readJsonBody(req);
        const result = verifyCertificateOffline(body.certificate, body.expectedPrefix || null, getJwks(store.getState()));
        return sendJson(res, 200, result);
      }

      // Relying Parties (Art. 5b / 5f)
      if (method === 'GET' && pathname === '/api/rps') {
        const actor = requireAuth(req, urlObj, store.getState(), 'rps:read');
        const st = store.getState();
        const rps = (st.relyingParties || [])
          .filter((r) => canAccessMemberState(actor, r.memberState))
          .map((r) => ({ ...r, gate: evaluateRpGate(st, r.id) }));
        return sendJson(res, 200, { relyingParties: rps });
      }

      if (method === 'POST' && pathname === '/api/rps') {
        const actor = requireAuth(req, urlObj, store.getState(), 'rps:write');
        const body = await readJsonBody(req);
        const rp = store.mutate((st) => registerRelyingParty(st, body, actor));
        sseHub.broadcast('rp.registered', { rpId: rp.id, eudiRpId: rp.eudiRpId, memberState: rp.memberState }, rp.memberState);
        await dispatchEvent(store.getState(), 'rp.registered', { rpId: rp.id, eudiRpId: rp.eudiRpId, memberState: rp.memberState }, { allowLoopback: allowLoopbackWebhooks });
        store.save();
        return sendJson(res, 201, rp);
      }

      const rpPolicyMatch = pathname.match(/^\/api\/rps\/([^/]+)\/policy$/);
      if (method === 'PATCH' && rpPolicyMatch) {
        const actor = requireAuth(req, urlObj, store.getState(), 'rps:write');
        const body = await readJsonBody(req);
        const rp = store.mutate((st) => updateRelyingPartyPolicy(st, rpPolicyMatch[1], body, actor));
        sseHub.broadcast('rp.policy_updated', { rpId: rp.id, compliant: rp.purposeLint.compliant }, rp.memberState);
        return sendJson(res, 200, rp);
      }

      const rpCertMatch = pathname.match(/^\/api\/rps\/([^/]+)\/certify$/);
      if (method === 'POST' && rpCertMatch) {
        const actor = requireAuth(req, urlObj, store.getState(), 'rps:certify');
        const body = await readJsonBody(req);
        const out = store.mutate((st) => certifyRelyingParty(st, rpCertMatch[1], actor, body.notes));
        sseHub.broadcast('rp.certified', { rpId: out.rp.id, eudiRpId: out.rp.eudiRpId }, out.rp.memberState);
        await dispatchEvent(store.getState(), 'rp.certified', { rpId: out.rp.id, eudiRpId: out.rp.eudiRpId, certificate: out.certificate }, { allowLoopback: allowLoopbackWebhooks });
        store.save();
        return sendJson(res, 200, out);
      }

      const rpGateMatch = pathname.match(/^\/api\/rps\/([^/]+)\/eidas-gate$/);
      if (method === 'GET' && rpGateMatch) {
        const actor = requireAuth(req, urlObj, store.getState(), 'rps:read');
        const st = store.getState();
        const rp = (st.relyingParties || []).find((r) => r.id === rpGateMatch[1]);
        if (!rp) return sendJson(res, 404, { error: 'Relying Party not found', code: 'RP_NOT_FOUND' });
        assertMemberStateAccess(actor, rp.memberState);
        return sendJson(res, 200, evaluateRpGate(st, rp.id));
      }

      // EUDI Wallet Verifications (SD-JWT VC & ISO 18013-5 mdoc)
      if (method === 'GET' && pathname === '/api/verifications') {
        const actor = requireAuth(req, urlObj, store.getState(), 'verifications:read');
        const list = (store.getState().verifications || []).filter((v) => canAccessMemberState(actor, v.memberState));
        return sendJson(res, 200, { verifications: list });
      }

      if (method === 'POST' && pathname === '/api/verifications') {
        const actor = requireAuth(req, urlObj, store.getState(), 'verifications:write');
        const body = await readJsonBody(req);
        const rec = store.mutate((st) => verifyWalletPresentation(st, body, actor));
        sseHub.broadcast('wallet.verified', { verificationId: rec.id, rpId: rec.rpId, valid: rec.valid }, rec.memberState);
        await dispatchEvent(store.getState(), 'wallet.verified', { verificationId: rec.id, rpId: rec.rpId, format: rec.format, valid: rec.valid }, { allowLoopback: allowLoopbackWebhooks });
        store.save();
        return sendJson(res, 201, rec);
      }

      // EU LOTL QTSP Registry
      if (method === 'GET' && pathname === '/api/qtsps') {
        const actor = requireAuth(req, urlObj, store.getState(), 'qtsps:read');
        const list = (store.getState().qtsps || []).filter((q) => canAccessMemberState(actor, q.memberState));
        return sendJson(res, 200, { qtsps: list });
      }

      if (method === 'POST' && pathname === '/api/qtsps') {
        const actor = requireAuth(req, urlObj, store.getState(), 'qtsps:write');
        const body = await readJsonBody(req);
        const qtsp = store.mutate((st) => registerQtsp(st, body, actor));
        sseHub.broadcast('qtsp.registered', { qtspId: qtsp.id, memberState: qtsp.memberState }, qtsp.memberState);
        return sendJson(res, 201, qtsp);
      }

      const qtspStatusMatch = pathname.match(/^\/api\/qtsps\/([^/]+)\/status$/);
      if (method === 'PATCH' && qtspStatusMatch) {
        const actor = requireAuth(req, urlObj, store.getState(), 'qtsps:write');
        const body = await readJsonBody(req);
        const qtsp = store.mutate((st) => updateQtspStatus(st, qtspStatusMatch[1], body, actor));
        return sendJson(res, 200, qtsp);
      }

      const qtspCertMatch = pathname.match(/^\/api\/qtsps\/([^/]+)\/certify$/);
      if (method === 'POST' && qtspCertMatch) {
        const actor = requireAuth(req, urlObj, store.getState(), 'qtsps:certify');
        const body = await readJsonBody(req);
        const out = store.mutate((st) => certifyQtspLotl(st, qtspCertMatch[1], actor, body.notes));
        return sendJson(res, 200, out);
      }

      // QES / QSeal / QTimestamp Validations (Art. 25 / 32 / ETSI TS 119 102-2)
      if (method === 'GET' && pathname === '/api/qes-validations') {
        const actor = requireAuth(req, urlObj, store.getState(), 'qes:read');
        const list = (store.getState().qesValidations || []).filter((q) => canAccessMemberState(actor, q.memberState));
        return sendJson(res, 200, { qesValidations: list });
      }

      if (method === 'POST' && pathname === '/api/qes-validations') {
        const actor = requireAuth(req, urlObj, store.getState(), 'qes:write');
        const body = await readJsonBody(req);
        const rec = store.mutate((st) => recordQesValidation(st, body, actor));
        sseHub.broadcast('qes.validated', { validationId: rec.id, valid: rec.valid }, rec.memberState);
        return sendJson(res, 201, rec);
      }

      // Art. 19a / 5c 24h Security Incidents
      if (method === 'GET' && pathname === '/api/incidents') {
        const actor = requireAuth(req, urlObj, store.getState(), 'incidents:read');
        const list = (store.getState().incidents || []).filter((i) => canAccessMemberState(actor, i.memberState));
        return sendJson(res, 200, { incidents: list });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const actor = requireAuth(req, urlObj, store.getState(), 'incidents:write');
        const body = await readJsonBody(req);
        const inc = store.mutate((st) => reportIncident(st, body, actor));
        sseHub.broadcast('incident.reported', { incidentId: inc.id, severity: inc.severity }, inc.memberState);
        return sendJson(res, 201, inc);
      }

      const incCloseMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/);
      if (method === 'POST' && incCloseMatch) {
        const actor = requireAuth(req, urlObj, store.getState(), 'incidents:close');
        const body = await readJsonBody(req);
        const inc = store.mutate((st) => closeIncident(st, incCloseMatch[1], body, actor));
        return sendJson(res, 200, inc);
      }

      // Waivers, Supervisory Freeze & 24h Posture Radar
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, urlObj, store.getState(), 'waivers:read');
        const list = (store.getState().waivers || []).filter((w) => canAccessMemberState(actor, w.memberState));
        return sendJson(res, 200, { waivers: list });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, urlObj, store.getState(), 'waivers:write');
        const body = await readJsonBody(req);
        const wav = store.mutate((st) => requestWaiver(st, body, actor));
        return sendJson(res, 201, wav);
      }

      const wavApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && wavApproveMatch) {
        const actor = requireAuth(req, urlObj, store.getState(), 'waivers:approve');
        const wav = store.mutate((st) => approveWaiver(st, wavApproveMatch[1], actor));
        return sendJson(res, 200, wav);
      }

      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, urlObj, store.getState(), 'governance:freeze');
        const body = await readJsonBody(req);
        const gov = store.mutate((st) => setSupervisoryFreeze(st, body.freeze, body.reason, actor));
        sseHub.broadcast('governance.freeze', gov, 'ALL');
        return sendJson(res, 200, gov);
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, urlObj, store.getState(), 'radar:run');
        const body = await readJsonBody(req);
        const run = store.mutate((st) => runPostureRadar(st, actor, { force: Boolean(body.force) }));
        sseHub.broadcast('radar.completed', { radarId: run.id, postureScorePct: run.postureScorePct }, 'ALL');
        return sendJson(res, 201, run);
      }

      // 7-Year AES-256-GCM Evidence Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, urlObj, store.getState(), 'vault:read');
        const vault = ensureVault(store.getState());
        const docs = vault.documents
          .filter((d) => canAccessMemberState(actor, d.memberState))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, { kekVersion: vault.kekVersion, documents: docs });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, urlObj, store.getState(), 'vault:write');
        const body = await readJsonBody(req);
        const st = store.getState();
        let memberState = body.memberState;
        if (!memberState && body.rpId) {
          const rp = (st.relyingParties || []).find((r) => r.id === body.rpId);
          if (rp) memberState = rp.memberState;
        }
        memberState = String(memberState || 'DE').toUpperCase();
        assertMemberStateAccess(actor, memberState);
        const doc = store.mutate((s) => storeVaultDocument(s, { ...body, memberState }, actor));
        return sendJson(res, 201, doc);
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, urlObj, store.getState(), 'vault:rotate');
        const out = store.mutate((s) => rotateVaultKek(s, actor));
        return sendJson(res, 200, out);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'GET' && vaultDecryptMatch) {
        const actor = requireAuth(req, urlObj, store.getState(), 'vault:decrypt');
        const docMeta = (ensureVault(store.getState()).documents || []).find((d) => d.id === vaultDecryptMatch[1]);
        if (docMeta) assertMemberStateAccess(actor, docMeta.memberState);
        const out = store.mutate((s) => decryptVaultDocument(s, vaultDecryptMatch[1], actor));
        return sendJson(res, 200, out);
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, urlObj, store.getState(), 'vault:hold');
        const body = await readJsonBody(req);
        const docMeta = (ensureVault(store.getState()).documents || []).find((d) => d.id === vaultHoldMatch[1]);
        if (docMeta) assertMemberStateAccess(actor, docMeta.memberState);
        const out = store.mutate((s) => setLegalHold(s, vaultHoldMatch[1], body.hold, body.reason, actor));
        return sendJson(res, 200, out);
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, urlObj, store.getState(), 'vault:shred');
        const body = await readJsonBody(req);
        const docMeta = (ensureVault(store.getState()).documents || []).find((d) => d.id === vaultShredMatch[1]);
        if (docMeta) assertMemberStateAccess(actor, docMeta.memberState);
        const out = store.mutate((s) => shredVaultDocument(s, vaultShredMatch[1], actor, { bypassRetention: Boolean(body.bypassRetention) }));
        return sendJson(res, 200, out);
      }

      // External Portal Admin Management
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, urlObj, store.getState(), 'portal:admin');
        const invites = (store.getState().portalInvites || [])
          .filter((i) => canAccessMemberState(actor, i.memberState))
          .map((i) => ({
            id: i.id,
            rpId: i.rpId,
            memberState: i.memberState,
            portalRole: i.portalRole,
            recipientName: i.recipientName,
            recipientEmail: i.recipientEmail,
            status: i.status,
            notesCount: (i.notes || []).length,
            createdAt: i.createdAt,
          }));
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, urlObj, store.getState(), 'portal:admin');
        const body = await readJsonBody(req);
        const invite = store.mutate((s) => createPortalInvite(s, body, actor));
        return sendJson(res, 201, invite);
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        const actor = requireAuth(req, urlObj, store.getState(), 'portal:admin');
        const body = await readJsonBody(req);
        const out = store.mutate((s) => revokePortalTokenOrInvite(s, { inviteId: body.inviteId, jti: body.jti }, actor));
        return sendJson(res, 200, out);
      }

      // Webhooks, JWKS Key Rotation & Audit Ledger
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, urlObj, store.getState(), 'webhooks:read');
        const st = store.getState();
        return sendJson(res, 200, {
          webhooks: (st.webhooks || []).map((w) => ({
            id: w.id,
            name: w.name,
            url: w.url,
            events: w.events,
            active: w.active,
            previousSecretExpiresAt: w.previousSecretExpiresAt,
            createdAt: w.createdAt,
          })),
          deliveries: (st.webhookDeliveries || []).slice(-30).reverse(),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, urlObj, store.getState(), 'webhooks:write');
        const body = await readJsonBody(req);
        const ep = store.mutate((s) => createWebhookEndpoint(s, body, actor, { allowLoopback: allowLoopbackWebhooks }));
        return sendJson(res, 201, ep);
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, urlObj, store.getState(), 'webhooks:write');
        const body = await readJsonBody(req);
        const out = store.mutate((s) => rotateWebhookSecret(s, whRotateMatch[1], actor, body.graceSeconds));
        return sendJson(res, 200, out);
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(req, urlObj, store.getState(), 'webhooks:write');
        const replayed = await replayDelivery(store.getState(), whReplayMatch[1], actor, { allowLoopback: allowLoopbackWebhooks });
        store.save();
        return sendJson(res, 200, replayed);
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, urlObj, store.getState(), 'keys:rotate');
        const out = store.mutate((s) => {
          const rotated = rotateSigningKeys(s);
          appendAudit(s, 'SIGNING_KEY_ROTATED', actor, { activeKid: rotated.activeKid, totalKeys: rotated.totalKeys });
          return rotated;
        });
        return sendJson(res, 200, out);
      }

      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, urlObj, store.getState(), 'audit:read');
        const st = store.getState();
        const chain = verifyAuditChain(st.auditLog || []);
        const entries = (st.auditLog || []).filter((e) => canAccessMemberState(actor, e.memberStateScope)).slice(-100).reverse();
        return sendJson(res, 200, { chain, entries });
      }

      // Regulatory Exports (BOM CSVs, Art. 5b JSON, ETSI LOTL JSON, A4 Supervisory Dossier HTML, Forensic Bundle)
      if (method === 'GET' && pathname === '/api/exports/rps.csv') {
        const actor = requireAuth(req, urlObj, store.getState(), 'exports:read');
        return sendBuffer(res, 200, exportRpsCsv(store.getState(), actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="eidasforge-relying-parties.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/verifications.csv') {
        const actor = requireAuth(req, urlObj, store.getState(), 'exports:read');
        return sendBuffer(res, 200, exportVerificationsCsv(store.getState(), actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="eidasforge-verifications.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/qtsps.csv') {
        const actor = requireAuth(req, urlObj, store.getState(), 'exports:read');
        return sendBuffer(res, 200, exportQtspsCsv(store.getState(), actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="eidasforge-qtsps.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/qes-validations.csv') {
        const actor = requireAuth(req, urlObj, store.getState(), 'exports:read');
        return sendBuffer(res, 200, exportQesCsv(store.getState(), actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="eidasforge-qes-validations.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        const actor = requireAuth(req, urlObj, store.getState(), 'exports:read');
        return sendBuffer(res, 200, exportAuditCsv(store.getState(), actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="eidasforge-audit.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/rp-registry.json') {
        const actor = requireAuth(req, urlObj, store.getState(), 'exports:read');
        return sendJson(res, 200, buildArt5bRpRegistryPackage(store.getState(), actor));
      }

      if (method === 'GET' && pathname === '/api/exports/lotl-snapshot.json') {
        const actor = requireAuth(req, urlObj, store.getState(), 'exports:read');
        return sendJson(res, 200, buildEtsiLotlSnapshot(store.getState(), actor));
      }

      if (method === 'GET' && pathname === '/api/exports/supervisory-dossier.html') {
        const actor = requireAuth(req, urlObj, store.getState(), 'exports:read');
        const html = buildSupervisoryDossierHtml(store.getState(), actor);
        return sendBuffer(res, 200, Buffer.from(html, 'utf8'), 'text/html; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/exports/forensic-bundle.json') {
        const actor = requireAuth(req, urlObj, store.getState(), 'exports:read');
        return sendJson(res, 200, buildForensicBundle(store.getState(), actor));
      }

      return sendJson(res, 404, { error: `Route ${method} ${pathname} not found`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      const payload = { error: err.message || 'Internal server error', code: err.code || 'INTERNAL_ERROR' };
      if (err.retryAfterSec) payload.retryAfterSec = err.retryAfterSec;
      return sendJson(res, status, payload, err.retryAfterSec ? { 'Retry-After': String(err.retryAfterSec) } : {});
    }
  });

  return { server, store, sseHub };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3100);
  const host = process.env.HOST || '127.0.0.1';
  const { server } = createApp();
  server.listen(port, host, () => {
    console.log(`eIDASForge EU eIDAS 2.0 Command Studio listening on http://${host}:${port}`);
  });
}

module.exports = { createApp };
