'use strict';

const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const {
  parseSafeJson,
  buildPublicJwks,
  rotateSigningKey,
  verifyPortalToken,
  hasPermission,
  canAccessMemberState,
  authenticateApiKey,
  appendAudit,
  verifyAuditChain,
  setSecurityHeaders,
} = require('./security');
const {
  CBAM_REGIMES,
  COVERED_CN_CATALOG,
  ORIGIN_CARBON_PRICING,
  calculateEmbeddedEmissions,
  calculateCarbonPriceDeduction,
  evaluateCertificateHolding,
  lintCbamSubmission,
} = require('./cbam-engine');
const {
  createImporter,
  createInstallation,
  certifyInstallation,
  recordShipment,
  purchaseCertificates,
  repurchaseCertificates,
  createDeclaration,
  certifyDeclaration,
} = require('./declaration-engine');
const {
  evaluateCustomsGate,
  createWaiver,
  approveWaiver,
  revokeWaiver,
  setAuditFreeze,
  runPostureRadar,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalJti,
  submitPortalInstallationEmissions,
  buildOverview,
  buildPublicPosture,
} = require('./governance-engine');
const {
  storeVaultDocument,
  decryptVaultDocument,
  rotateVaultKek,
  setVaultLegalHold,
  cryptoShredVaultDocument,
  sanitizeVaultRecord,
} = require('./vault-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  emitWebhookEvent,
  replayDelivery,
} = require('./webhook-engine');
const {
  exportShipmentsCsv,
  exportJournalEntriesCsv,
  exportInstallationsCsv,
  exportDeclarationRegistryXml,
  exportAuditPackHtml,
  buildPrometheusMetrics,
} = require('./exporters');
const { createInitialState } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const STATIC_FILES = {
  '/': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/index.html': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/styles.css': { file: 'styles.css', type: 'text/css; charset=utf-8' },
  '/app.js': { file: 'app.js', type: 'application/javascript; charset=utf-8' },
  '/portal': { file: 'portal.html', type: 'text/html; charset=utf-8' },
  '/portal.html': { file: 'portal.html', type: 'text/html; charset=utf-8' },
  '/portal.js': { file: 'portal.js', type: 'application/javascript; charset=utf-8' },
  '/widget.js': { file: 'widget.js', type: 'application/javascript; charset=utf-8' },
};

function sendJson(res, statusCode, body) {
  const payload = JSON.stringify(body, (_k, v) => (typeof v === 'bigint' ? v.toString() : v));
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'Cache-Control': 'no-store',
  });
  res.end(payload);
}

function sendError(res, err) {
  const status = err.statusCode || 500;
  sendJson(res, status, {
    error: err.message || 'Internal Server Error',
    code: err.code || 'INTERNAL_ERROR',
  });
}

function readRequestBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        const err = new Error('Request payload exceeds maximum allowed size');
        err.code = 'PAYLOAD_TOO_LARGE';
        err.statusCode = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function createApp(options = {}) {
  const dataPath = options.dataPath || path.join(__dirname, '..', 'data', 'cbamforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const store = new AtomicStore(dataPath);
  const sseHub = new SseHub();

  let state = store.exists() ? store.load() : createInitialState();
  if (!store.exists()) {
    store.save(state);
  }

  function persist() {
    store.save(state);
  }

  function requireAuth(req, permission) {
    const actor = authenticateApiKey(state, req);
    if (!actor) {
      const err = new Error('Authentication required. Provide X-API-Key or Bearer token.');
      err.code = 'UNAUTHORIZED';
      err.statusCode = 401;
      throw err;
    }
    if (permission && !hasPermission(actor, permission)) {
      const err = new Error(`Role ${actor.role} lacks required permission "${permission}"`);
      err.code = 'FORBIDDEN';
      err.statusCode = 403;
      throw err;
    }
    return actor;
  }

  function enforceMemberStateAccess(actor, memberState) {
    if (!canAccessMemberState(actor, memberState)) {
      const err = new Error(`Member-state RBAC violation: actor cannot access ${memberState}`);
      err.code = 'MEMBER_STATE_SCOPE_FORBIDDEN';
      err.statusCode = 403;
      throw err;
    }
  }

  function requirePortalToken(req) {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : String(req.headers['x-portal-token'] || '').trim();
    const verified = verifyPortalToken(state.portalSecret, token, state.revokedPortalJtis);
    if (!verified.valid) {
      const err = new Error(`External Supplier Portal token rejected: ${verified.code}`);
      err.code = verified.code;
      err.statusCode = 401;
      throw err;
    }
    return verified.payload;
  }

  async function notify(eventName, payload) {
    sseHub.broadcast(eventName, payload);
    try {
      await emitWebhookEvent(state, eventName, payload, { allowLoopback: allowLoopbackWebhooks });
      persist();
    } catch {
      // webhook errors are recorded in delivery history
    }
  }

  async function handleRequest(req, res) {
    setSecurityHeaders(res);
    const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = parsedUrl.pathname;
    const method = req.method.toUpperCase();

    try {
      // Static assets
      if (method === 'GET' && STATIC_FILES[pathname]) {
        const asset = STATIC_FILES[pathname];
        const filePath = path.join(PUBLIC_DIR, asset.file);
        const content = fs.readFileSync(filePath);
        res.writeHead(200, {
          'Content-Type': asset.type,
          'Content-Length': content.length,
          'Cache-Control': 'no-cache',
        });
        res.end(content);
        return;
      }

      // Public / Unauthenticated endpoints
      if (method === 'GET' && pathname === '/api/health') {
        sendJson(res, 200, {
          status: 'ok',
          product: 'CBAMForge',
          version: '1.0.0',
          regime: 'EU_CBAM_2023_956_AND_UK_CBAM',
          timestamp: new Date().toISOString(),
        });
        return;
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        sendJson(res, 200, buildPublicJwks(state));
        return;
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        sendJson(res, 200, buildPublicPosture(state));
        return;
      }

      if (method === 'GET' && pathname === '/metrics') {
        const metrics = buildPrometheusMetrics(state);
        res.writeHead(200, {
          'Content-Type': 'text/plain; version=0.0.4; charset=utf-8',
          'Content-Length': Buffer.byteLength(metrics),
        });
        res.end(metrics);
        return;
      }

      // External Non-EU Installation Supplier Portal endpoints (strictly isolated paths)
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = parseSafeJson(await readRequestBody(req));
        const session = authenticatePortalInvite(state, body.inviteId, body.pin);
        sendJson(res, 200, session);
        return;
      }

      if (method === 'GET' && pathname === '/api/portal/profile') {
        const portalUser = requirePortalToken(req);
        const requestedInstId = parsedUrl.searchParams.get('installationId');
        if (requestedInstId && requestedInstId !== portalUser.installationId) {
          const err = new Error('Cross-installation portal access forbidden');
          err.code = 'PORTAL_INSTALLATION_ISOLATION';
          err.statusCode = 403;
          throw err;
        }
        const inst = state.installations.find((x) => x.id === portalUser.installationId);
        if (!inst) {
          const err = new Error('Installation not found');
          err.code = 'INSTALLATION_NOT_FOUND';
          err.statusCode = 404;
          throw err;
        }
        const instShipments = state.shipments
          .filter((s) => s.installationId === inst.id)
          .map((s) => ({
            id: s.id,
            customsMrn: s.customsMrn,
            importDate: s.importDate,
            reportingYear: s.reportingYear,
            quarter: s.quarter,
            cnCode: s.cnCode,
            massKg: s.massKg,
            reportingMethod: s.reportingMethod,
            grossSeeGPerKg: s.grossSeeGPerKg,
          }));
        sendJson(res, 200, {
          installation: {
            id: inst.id,
            operatorCode: inst.operatorCode,
            name: inst.name,
            country: inst.country,
            primaryCnCode: inst.primaryCnCode,
            sector: inst.sector,
            directSeeGPerKg: inst.directSeeGPerKg,
            indirectSeeGPerKg: inst.indirectSeeGPerKg,
            precursors: inst.precursors,
            verificationStatus: inst.verificationStatus,
            accreditedVerifierId: inst.accreditedVerifierId,
          },
          shipments: instShipments,
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/portal/emissions') {
        const portalUser = requirePortalToken(req);
        const body = parseSafeJson(await readRequestBody(req));
        const result = submitPortalInstallationEmissions(state, portalUser, body);
        persist();
        await notify('portal.emissions_submitted', result);
        sendJson(res, 200, result);
        return;
      }

      // Live SSE stream
      if (method === 'GET' && pathname === '/api/stream') {
        requireAuth(req, 'overview:read');
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        res.write(`event: connected\ndata: ${JSON.stringify({ product: 'CBAMForge', connectedAt: new Date().toISOString() })}\n\n`);
        sseHub.add(res);
        return;
      }

      // Authenticated Overview & Catalogs
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, 'overview:read');
        sendJson(res, 200, buildOverview(state, actor));
        return;
      }

      if (method === 'GET' && pathname === '/api/catalog') {
        requireAuth(req, 'overview:read');
        sendJson(res, 200, {
          regimes: CBAM_REGIMES,
          cnCodes: COVERED_CN_CATALOG,
          originCarbonPricing: ORIGIN_CARBON_PRICING,
          weeklyEuEtsPriceEurCents: state.marketConfig.weeklyEuEtsPriceEurCents,
        });
        return;
      }

      // Stateless Exact BigInt Calculators & Linter
      if (method === 'POST' && pathname === '/api/calc/see') {
        requireAuth(req, 'overview:read');
        const body = parseSafeJson(await readRequestBody(req));
        sendJson(res, 200, calculateEmbeddedEmissions(body));
        return;
      }

      if (method === 'POST' && pathname === '/api/calc/carbon-deduction') {
        requireAuth(req, 'overview:read');
        const body = parseSafeJson(await readRequestBody(req));
        sendJson(res, 200, calculateCarbonPriceDeduction(body));
        return;
      }

      if (method === 'POST' && pathname === '/api/calc/holding-80pct') {
        requireAuth(req, 'overview:read');
        const body = parseSafeJson(await readRequestBody(req));
        sendJson(res, 200, evaluateCertificateHolding(body));
        return;
      }

      if (method === 'POST' && pathname === '/api/lint/submission') {
        requireAuth(req, 'overview:read');
        const body = parseSafeJson(await readRequestBody(req));
        sendJson(res, 200, lintCbamSubmission(body));
        return;
      }

      // Importers (Authorized CBAM Declarants)
      if (method === 'GET' && pathname === '/api/importers') {
        const actor = requireAuth(req, 'importers:read');
        const items = state.importers.filter((i) => canAccessMemberState(actor, i.memberState));
        sendJson(res, 200, { importers: items });
        return;
      }

      if (method === 'POST' && pathname === '/api/importers') {
        const actor = requireAuth(req, 'importers:write');
        const body = parseSafeJson(await readRequestBody(req));
        const ms = String(body.memberState || String(body.eori || '').slice(0, 2)).toUpperCase();
        if (ms) enforceMemberStateAccess(actor, ms);
        const importer = createImporter(state, body, actor);
        persist();
        await notify('importer.created', { id: importer.id, eori: importer.eori });
        sendJson(res, 201, importer);
        return;
      }

      // Non-EU Installations
      if (method === 'GET' && pathname === '/api/installations') {
        const actor = requireAuth(req, 'installations:read');
        const items = state.installations.filter((x) => canAccessMemberState(actor, x.memberStateScope));
        sendJson(res, 200, { installations: items });
        return;
      }

      if (method === 'POST' && pathname === '/api/installations') {
        const actor = requireAuth(req, 'installations:write');
        const body = parseSafeJson(await readRequestBody(req));
        const ms = String(body.memberStateScope || (actor.memberStates?.[0] || 'DE')).toUpperCase();
        enforceMemberStateAccess(actor, ms);
        const inst = createInstallation(state, { ...body, memberStateScope: ms }, actor);
        persist();
        await notify('installation.created', { id: inst.id, operatorCode: inst.operatorCode });
        sendJson(res, 201, inst);
        return;
      }

      const instCertMatch = /^\/api\/installations\/([^/]+)\/certify$/.exec(pathname);
      if (method === 'POST' && instCertMatch) {
        const actor = requireAuth(req, 'installations:certify');
        const target = state.installations.find((x) => x.id === instCertMatch[1]);
        if (target) enforceMemberStateAccess(actor, target.memberStateScope);
        const body = parseSafeJson(await readRequestBody(req));
        const inst = certifyInstallation(state, instCertMatch[1], body, actor);
        persist();
        await notify('installation.verified', { id: inst.id, operatorCode: inst.operatorCode });
        sendJson(res, 200, inst);
        return;
      }

      // Shipments
      if (method === 'GET' && pathname === '/api/shipments') {
        const actor = requireAuth(req, 'shipments:read');
        const items = state.shipments.filter((s) => canAccessMemberState(actor, s.memberState));
        sendJson(res, 200, { shipments: items });
        return;
      }

      if (method === 'POST' && pathname === '/api/shipments') {
        const actor = requireAuth(req, 'shipments:write');
        const body = parseSafeJson(await readRequestBody(req));
        const imp = state.importers.find((i) => i.id === body.importerId || i.eori === String(body.eori || '').toUpperCase());
        if (imp) enforceMemberStateAccess(actor, imp.memberState);
        const shipment = recordShipment(state, body, actor);
        persist();
        await notify('shipment.recorded', { id: shipment.id, customsMrn: shipment.customsMrn, eori: shipment.importerEori });
        sendJson(res, 201, shipment);
        return;
      }

      // Certificates Inventory & Art. 23 Repurchase
      if (method === 'GET' && pathname === '/api/certificates/transactions') {
        const actor = requireAuth(req, 'certificates:read');
        const items = state.certificateTransactions.filter((t) => canAccessMemberState(actor, t.memberState));
        sendJson(res, 200, { transactions: items });
        return;
      }

      if (method === 'POST' && pathname === '/api/certificates/purchase') {
        const actor = requireAuth(req, 'certificates:write');
        const body = parseSafeJson(await readRequestBody(req));
        const imp = state.importers.find((i) => i.id === body.importerId || i.eori === String(body.eori || '').toUpperCase());
        if (imp) enforceMemberStateAccess(actor, imp.memberState);
        const result = purchaseCertificates(state, body, actor);
        persist();
        await notify('certificates.purchased', { importerId: result.transaction.importerId, quantity: result.transaction.quantity });
        sendJson(res, 201, result);
        return;
      }

      if (method === 'POST' && pathname === '/api/certificates/repurchase') {
        const actor = requireAuth(req, 'certificates:write');
        const body = parseSafeJson(await readRequestBody(req));
        const imp = state.importers.find((i) => i.id === body.importerId || i.eori === String(body.eori || '').toUpperCase());
        if (imp) enforceMemberStateAccess(actor, imp.memberState);
        const result = repurchaseCertificates(state, body, actor);
        persist();
        await notify('certificates.repurchased', { importerId: result.transaction.importerId, quantity: result.transaction.quantity });
        sendJson(res, 200, result);
        return;
      }

      // Declarations
      if (method === 'GET' && pathname === '/api/declarations') {
        const actor = requireAuth(req, 'declarations:read');
        const items = state.declarations.filter((d) => canAccessMemberState(actor, d.memberState));
        sendJson(res, 200, { declarations: items });
        return;
      }

      if (method === 'POST' && pathname === '/api/declarations') {
        const actor = requireAuth(req, 'declarations:write');
        const body = parseSafeJson(await readRequestBody(req));
        const imp = state.importers.find((i) => i.id === body.importerId || i.eori === String(body.eori || '').toUpperCase());
        if (imp) enforceMemberStateAccess(actor, imp.memberState);
        const decl = createDeclaration(state, body, actor);
        persist();
        await notify('declaration.created', { id: decl.id, eori: decl.importerEori });
        sendJson(res, 201, decl);
        return;
      }

      const declCertMatch = /^\/api\/declarations\/([^/]+)\/certify$/.exec(pathname);
      if (method === 'POST' && declCertMatch) {
        const actor = requireAuth(req, 'declarations:certify');
        const target = state.declarations.find((d) => d.id === declCertMatch[1]);
        if (target) enforceMemberStateAccess(actor, target.memberState);
        const decl = certifyDeclaration(state, declCertMatch[1], actor);
        persist();
        await notify('declaration.certified', { id: decl.id, eori: decl.importerEori });
        sendJson(res, 200, decl);
        return;
      }

      // Programmable Customs Release Gate
      if (method === 'GET' && pathname === '/api/gate/customs') {
        const actor = requireAuth(req, 'importers:read');
        const query = {
          importerId: parsedUrl.searchParams.get('importerId'),
          eori: parsedUrl.searchParams.get('eori'),
          reportingYear: parsedUrl.searchParams.get('reportingYear'),
        };
        const gate = evaluateCustomsGate(state, query);
        enforceMemberStateAccess(actor, gate.memberState);
        sendJson(res, 200, gate);
        return;
      }

      // Journal Entries
      if (method === 'GET' && pathname === '/api/journal-entries') {
        const actor = requireAuth(req, 'exports:read');
        const items = state.journalEntries.filter((j) => canAccessMemberState(actor, j.memberState));
        sendJson(res, 200, { journalEntries: items });
        return;
      }

      // Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:read');
        const items = state.waivers.filter((w) => canAccessMemberState(actor, w.memberState));
        sendJson(res, 200, { waivers: items });
        return;
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:write');
        const body = parseSafeJson(await readRequestBody(req));
        const imp = state.importers.find((i) => i.id === body.importerId || i.eori === String(body.eori || '').toUpperCase());
        if (imp) enforceMemberStateAccess(actor, imp.memberState);
        const wvr = createWaiver(state, body, actor);
        persist();
        sendJson(res, 201, wvr);
        return;
      }

      const wvrApproveMatch = /^\/api\/waivers\/([^/]+)\/approve$/.exec(pathname);
      if (method === 'POST' && wvrApproveMatch) {
        const actor = requireAuth(req, 'waivers:approve');
        const target = state.waivers.find((w) => w.id === wvrApproveMatch[1]);
        if (target) enforceMemberStateAccess(actor, target.memberState);
        const wvr = approveWaiver(state, wvrApproveMatch[1], actor);
        persist();
        await notify('waiver.approved', { id: wvr.id, eori: wvr.importerEori });
        sendJson(res, 200, wvr);
        return;
      }

      const wvrRevokeMatch = /^\/api\/waivers\/([^/]+)\/revoke$/.exec(pathname);
      if (method === 'POST' && wvrRevokeMatch) {
        const actor = requireAuth(req, 'waivers:approve');
        const target = state.waivers.find((w) => w.id === wvrRevokeMatch[1]);
        if (target) enforceMemberStateAccess(actor, target.memberState);
        const wvr = revokeWaiver(state, wvrRevokeMatch[1], actor);
        persist();
        sendJson(res, 200, wvr);
        return;
      }

      // Governance: Global Audit Freeze & 24h Posture Radar & JWKS Key Rotation
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, 'governance:freeze');
        const body = parseSafeJson(await readRequestBody(req));
        const gov = setAuditFreeze(state, body.active, body.reason, actor);
        persist();
        await notify('governance.freeze_changed', gov);
        sendJson(res, 200, gov);
        return;
      }

      if (method === 'GET' && pathname === '/api/radar') {
        requireAuth(req, 'overview:read');
        sendJson(res, 200, { radarRuns: state.radarRuns || [] });
        return;
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, 'radar:run');
        const body = parseSafeJson(await readRequestBody(req));
        const run = runPostureRadar(state, body, actor);
        persist();
        await notify('radar.completed', { id: run.id, importersBlocked: run.importersBlocked });
        sendJson(res, 201, run);
        return;
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, 'keys:rotate');
        const newKey = rotateSigningKey(state);
        appendAudit(state, actor, 'JWKS_KEY_ROTATED', 'SIGNING_KEY', newKey.kid, {});
        persist();
        sendJson(res, 200, { activeKid: newKey.kid, jwks: buildPublicJwks(state) });
        return;
      }

      // 7-Year AES-256-GCM AAD Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:read');
        const items = (state.vault?.records || [])
          .filter((r) => canAccessMemberState(actor, r.memberState))
          .map(sanitizeVaultRecord);
        sendJson(res, 200, { activeKekVersion: state.vault.activeKekVersion, records: items });
        return;
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:write');
        const body = parseSafeJson(await readRequestBody(req));
        let memberState = body.memberState;
        if (!memberState && body.importerId) {
          const imp = state.importers.find((i) => i.id === body.importerId);
          if (imp) memberState = imp.memberState;
        }
        if (!memberState && body.installationId) {
          const inst = state.installations.find((x) => x.id === body.installationId);
          if (inst) memberState = inst.memberStateScope;
        }
        memberState = String(memberState || actor.memberStates?.[0] || 'DE').toUpperCase();
        enforceMemberStateAccess(actor, memberState);
        const rec = storeVaultDocument(state, { ...body, memberState }, actor);
        appendAudit(state, actor, 'VAULT_DOC_STORED', 'VAULT', rec.id, { docType: rec.docType, memberState });
        persist();
        sendJson(res, 201, rec);
        return;
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, 'vault:rotate');
        const resRot = rotateVaultKek(state);
        appendAudit(state, actor, 'VAULT_KEK_ROTATED', 'VAULT', `v${resRot.activeKekVersion}`, resRot);
        persist();
        sendJson(res, 200, resRot);
        return;
      }

      const vltDecryptMatch = /^\/api\/vault\/([^/]+)\/decrypt$/.exec(pathname);
      if (method === 'GET' && vltDecryptMatch) {
        const actor = requireAuth(req, 'vault:decrypt');
        const rawRec = (state.vault?.records || []).find((r) => r.id === vltDecryptMatch[1]);
        if (rawRec) enforceMemberStateAccess(actor, rawRec.memberState);
        const dec = decryptVaultDocument(state, vltDecryptMatch[1]);
        sendJson(res, 200, dec);
        return;
      }

      const vltHoldMatch = /^\/api\/vault\/([^/]+)\/legal-hold$/.exec(pathname);
      if (method === 'POST' && vltHoldMatch) {
        const actor = requireAuth(req, 'vault:hold');
        const rawRec = (state.vault?.records || []).find((r) => r.id === vltHoldMatch[1]);
        if (rawRec) enforceMemberStateAccess(actor, rawRec.memberState);
        const body = parseSafeJson(await readRequestBody(req));
        const updated = setVaultLegalHold(state, vltHoldMatch[1], body.active, body.reason);
        appendAudit(state, actor, 'VAULT_LEGAL_HOLD_UPDATED', 'VAULT', updated.id, { legalHold: updated.legalHold });
        persist();
        sendJson(res, 200, updated);
        return;
      }

      const vltShredMatch = /^\/api\/vault\/([^/]+)\/shred$/.exec(pathname);
      if (method === 'POST' && vltShredMatch) {
        const actor = requireAuth(req, 'vault:shred');
        const rawRec = (state.vault?.records || []).find((r) => r.id === vltShredMatch[1]);
        if (rawRec) enforceMemberStateAccess(actor, rawRec.memberState);
        const shredded = cryptoShredVaultDocument(state, vltShredMatch[1]);
        appendAudit(state, actor, 'VAULT_CRYPTO_SHREDDED', 'VAULT', shredded.id, {});
        persist();
        sendJson(res, 200, shredded);
        return;
      }

      // Admin Portal Management (never shadowed by external portal token guard)
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const items = state.portalInvites
          .filter((inv) => canAccessMemberState(actor, inv.memberStateScope))
          .map((inv) => ({
            id: inv.id,
            installationId: inv.installationId,
            operatorCode: inv.operatorCode,
            installationName: inv.installationName,
            country: inv.country,
            contactEmail: inv.contactEmail,
            active: inv.active,
            createdAt: inv.createdAt,
          }));
        sendJson(res, 200, { invites: items });
        return;
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const body = parseSafeJson(await readRequestBody(req));
        const inst = state.installations.find((x) => x.id === body.installationId);
        if (inst) enforceMemberStateAccess(actor, inst.memberStateScope);
        const created = createPortalInvite(state, body, actor);
        persist();
        sendJson(res, 201, created);
        return;
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        const actor = requireAuth(req, 'portal:admin');
        const body = parseSafeJson(await readRequestBody(req));
        const result = revokePortalJti(state, body.jti, actor);
        persist();
        sendJson(res, 200, result);
        return;
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, 'webhooks:read');
        sendJson(res, 200, { webhooks: state.webhooks, deliveries: state.webhookDeliveries });
        return;
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, 'webhooks:write');
        const body = parseSafeJson(await readRequestBody(req));
        const wh = registerWebhook(state, body, { allowLoopback: allowLoopbackWebhooks });
        appendAudit(state, actor, 'WEBHOOK_REGISTERED', 'WEBHOOK', wh.id, { url: wh.url, events: wh.events });
        persist();
        sendJson(res, 201, wh);
        return;
      }

      const whRotateMatch = /^\/api\/webhooks\/([^/]+)\/rotate$/.exec(pathname);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, 'webhooks:write');
        const wh = rotateWebhookSecret(state, whRotateMatch[1]);
        appendAudit(state, actor, 'WEBHOOK_SECRET_ROTATED', 'WEBHOOK', wh.id, {});
        persist();
        sendJson(res, 200, wh);
        return;
      }

      const whReplayMatch = /^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/.exec(pathname);
      if (method === 'POST' && whReplayMatch) {
        requireAuth(req, 'webhooks:write');
        const delivery = await replayDelivery(state, whReplayMatch[1], { allowLoopback: allowLoopbackWebhooks });
        persist();
        sendJson(res, 200, delivery);
        return;
      }

      // Exports (Member-State Scoped CSVs with Raw UTF-8 BOM, EU CBAM XML Dossier, XSS-Safe A4 HTML)
      if (method === 'GET' && pathname === '/api/exports/shipments.csv') {
        const actor = requireAuth(req, 'exports:read');
        const buf = exportShipmentsCsv(state, actor);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="cbamforge-shipments.csv"',
          'Content-Length': buf.length,
        });
        res.end(buf);
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/journal-entries.csv') {
        const actor = requireAuth(req, 'exports:read');
        const buf = exportJournalEntriesCsv(state, actor);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="cbamforge-journal-entries.csv"',
          'Content-Length': buf.length,
        });
        res.end(buf);
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/installations.csv') {
        const actor = requireAuth(req, 'exports:read');
        const buf = exportInstallationsCsv(state, actor);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="cbamforge-installations.csv"',
          'Content-Length': buf.length,
        });
        res.end(buf);
        return;
      }

      const xmlDeclMatch = /^\/api\/exports\/declarations\/([^/]+)\/cbam\.xml$/.exec(pathname);
      if (method === 'GET' && xmlDeclMatch) {
        const actor = requireAuth(req, 'exports:read');
        const decl = state.declarations.find((d) => d.id === xmlDeclMatch[1]);
        if (!decl) {
          const err = new Error('Declaration not found');
          err.code = 'DECLARATION_NOT_FOUND';
          err.statusCode = 404;
          throw err;
        }
        enforceMemberStateAccess(actor, decl.memberState);
        const xml = exportDeclarationRegistryXml(state, decl);
        res.writeHead(200, {
          'Content-Type': 'application/xml; charset=utf-8',
          'Content-Disposition': `attachment; filename="${decl.id}-cbam-registry.xml"`,
          'Content-Length': Buffer.byteLength(xml),
        });
        res.end(xml);
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/audit-pack.html') {
        const actor = requireAuth(req, 'exports:read');
        const html = exportAuditPackHtml(state, actor);
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Length': Buffer.byteLength(html),
        });
        res.end(html);
        return;
      }

      // Tamper-Evident Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        requireAuth(req, 'audit:read');
        sendJson(res, 200, {
          verification: verifyAuditChain(state.auditLog),
          entries: state.auditLog.slice(-100),
        });
        return;
      }

      sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      sendError(res, err);
    }
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res);
  });

  return {
    server,
    getState: () => state,
    saveState: persist,
    close: () =>
      new Promise((resolve) => {
        sseHub.closeAll();
        server.close(() => resolve());
      }),
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3088);
  const app = createApp();
  app.server.listen(port, () => {
    console.log(`CBAMForge listening on http://localhost:${port}`);
  });
}

module.exports = { createApp };
