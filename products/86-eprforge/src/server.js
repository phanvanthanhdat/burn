'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const {
  randomId,
  assertNoPrototypePollution,
  hasPermission,
  canAccessJurisdiction,
  securityHeaders,
  ensureSigningKeys,
  rotateSigningKeys,
  getJwks,
  verifyCertificateWithJwks,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  appendAudit,
  verifyAuditChain,
} = require('./security');
const {
  listStatutoryRegimes,
  listMaterialStreams,
  validateProUinFormat,
  calculateEcoModulatedFee,
  evaluateDeMinimis,
  lintPackagingBom,
} = require('./regime-engine');
const {
  registerProRegistration,
  createSkuBom,
  certifySkuBom,
  ingestSalesVolume,
} = require('./bom-engine');
const {
  prepareDeclaration,
  certifyDeclaration,
  createExceptionWaiver,
  approveExceptionWaiver,
  revokeExceptionWaiver,
  setGlobalAuditFreeze,
  evaluateMarketplaceGate,
  runComplianceRadar,
} = require('./filing-engine');
const {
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
  exportBomsCsv,
  exportSalesCsv,
  exportDeclarationsCsv,
  exportJournalEntriesCsv,
  exportProDeclarationDossierText,
  exportAuditPackHtml,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const CONTENT_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
};

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function sendText(res, status, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  const buf = Buffer.from(String(text), 'utf8');
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': contentType,
    'Content-Length': buf.length,
    'Cache-Control': 'no-store',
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
      try {
        const parsed = JSON.parse(raw);
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(err);
        const parseErr = new Error('Invalid JSON request body');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

function resolveActor(state, req) {
  const rawKey =
    req.headers['x-api-key'] ||
    (typeof req.headers.authorization === 'string' && req.headers.authorization.startsWith('Bearer ')
      ? req.headers.authorization.slice(7).trim()
      : '');
  if (!rawKey) return null;
  return (state.apiKeys || []).find((k) => k.key === rawKey) || null;
}

function requireAuth(state, req, perm) {
  const actor = resolveActor(state, req);
  if (!actor) {
    const err = new Error('Authentication required (provide X-API-Key)');
    err.status = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  if (perm && !hasPermission(actor, perm)) {
    const err = new Error(`Role ${actor.role} lacks required permission: ${perm}`);
    err.status = 403;
    err.code = 'FORBIDDEN';
    throw err;
  }
  return actor;
}

function enforceJurisdictionAccess(actor, jurisdictionCode) {
  if (!canAccessJurisdiction(actor, jurisdictionCode)) {
    const err = new Error(
      `Actor jurisdiction scope (${actor.jurisdictionScope}) forbids access to ${jurisdictionCode}`
    );
    err.status = 403;
    err.code = 'JURISDICTION_SCOPE_FORBIDDEN';
    throw err;
  }
}

function computeOverview(state, actor) {
  const regs = (state.registrations || []).filter((r) => canAccessJurisdiction(actor, r.jurisdictionCode));
  const boms = (state.boms || []).filter((b) =>
    (b.targetJurisdictions || []).some((j) => canAccessJurisdiction(actor, j))
  );
  const sales = (state.salesVolumes || []).filter((s) => canAccessJurisdiction(actor, s.jurisdictionCode));
  const decls = (state.declarations || []).filter((d) => canAccessJurisdiction(actor, d.jurisdictionCode));
  const waivers = (state.exceptions || []).filter((w) => canAccessJurisdiction(actor, w.jurisdictionCode));

  const totalPlacedGrams = sales.reduce((acc, s) => acc + s.totalPlacedGrams, 0);
  const totalNetFeeCents = sales.reduce((acc, s) => acc + s.totalNetFeeCents, 0);
  const totalBonusSavedCents = sales.reduce((acc, s) => acc + s.totalBonusCents, 0);
  const totalMalusExposureCents = sales.reduce((acc, s) => acc + s.totalMalusCents, 0);

  return {
    product: 'EPRForge',
    version: state.meta?.version || '1.0.0',
    actor: { id: actor.id, name: actor.name, role: actor.role, jurisdictionScope: actor.jurisdictionScope },
    governance: state.governance,
    kpis: {
      activeRegistrations: regs.filter((r) => r.status === 'ACTIVE').length,
      totalBoms: boms.length,
      certifiedBoms: boms.filter((b) => b.status === 'CERTIFIED').length,
      uncertifiedBoms: boms.filter((b) => b.status !== 'CERTIFIED').length,
      salesBatches: sales.length,
      totalPlacedGrams,
      totalPlacedKg: Number((totalPlacedGrams / 1000).toFixed(3)),
      totalNetFeeCents,
      totalBonusSavedCents,
      totalMalusExposureCents,
      preparedDeclarations: decls.filter((d) => d.status === 'PREPARED').length,
      certifiedDeclarations: decls.filter((d) => d.status === 'CERTIFIED').length,
      activeWaivers: waivers.filter((w) => w.status === 'APPROVED').length,
      vaultDocuments: (state.vault?.documents || []).filter((d) => !d.shredded && canAccessJurisdiction(actor, d.jurisdictionCode)).length,
    },
    radar: state.radar || null,
  };
}

function renderPrometheusMetrics(state) {
  const boms = state.boms || [];
  const sales = state.salesVolumes || [];
  const decls = state.declarations || [];
  const totalGrams = sales.reduce((a, s) => a + s.totalPlacedGrams, 0);
  const totalMalus = sales.reduce((a, s) => a + s.totalMalusCents, 0);
  const totalBonus = sales.reduce((a, s) => a + s.totalBonusCents, 0);
  return [
    '# HELP eprforge_active_registrations Active PRO UIN producer registrations',
    '# TYPE eprforge_active_registrations gauge',
    `eprforge_active_registrations ${(state.registrations || []).filter((r) => r.status === 'ACTIVE').length}`,
    '# HELP eprforge_boms_total Registered packaging/WEEE/battery SKU BOMs',
    '# TYPE eprforge_boms_total gauge',
    `eprforge_boms_total ${boms.length}`,
    '# HELP eprforge_boms_certified Certified EPRB1 SKU BOMs',
    '# TYPE eprforge_boms_certified gauge',
    `eprforge_boms_certified ${boms.filter((b) => b.status === 'CERTIFIED').length}`,
    '# HELP eprforge_placed_grams_total Total placed-on-market packaging grams',
    '# TYPE eprforge_placed_grams_total counter',
    `eprforge_placed_grams_total ${totalGrams}`,
    '# HELP eprforge_eco_bonus_cents_total Total eco-modulation PCR bonus savings in cents',
    '# TYPE eprforge_eco_bonus_cents_total counter',
    `eprforge_eco_bonus_cents_total ${totalBonus}`,
    '# HELP eprforge_eco_malus_cents_total Total eco-modulation malus surcharges in cents',
    '# TYPE eprforge_eco_malus_cents_total counter',
    `eprforge_eco_malus_cents_total ${totalMalus}`,
    '# HELP eprforge_declarations_certified Certified EPRD1 PRO declarations',
    '# TYPE eprforge_declarations_certified gauge',
    `eprforge_declarations_certified ${decls.filter((d) => d.status === 'CERTIFIED').length}`,
    '# HELP eprforge_audit_freeze_active Whether global EPR audit freeze is active',
    '# TYPE eprforge_audit_freeze_active gauge',
    `eprforge_audit_freeze_active ${state.governance?.globalAuditFreeze ? 1 : 0}`,
    '',
  ].join('\n');
}

function serveStaticFile(res, relPath) {
  const safePath = path.normalize(relPath).replace(/^(\.\.[/\\])+/, '');
  const fullPath = path.join(PUBLIC_DIR, safePath);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
    return sendJson(res, 404, { error: 'NOT_FOUND', message: 'Static asset not found' });
  }
  const ext = path.extname(fullPath).toLowerCase();
  const ct = CONTENT_TYPES[ext] || 'application/octet-stream';
  const buf = fs.readFileSync(fullPath);
  res.writeHead(200, {
    ...securityHeaders(),
    'Content-Type': ct,
    'Content-Length': buf.length,
    'Cache-Control': 'no-cache',
  });
  res.end(buf);
}

function createAppServer(options = {}) {
  const dataPath = options.dataPath || path.join(__dirname, '..', 'data', 'eprforge-state.json');
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks || process.env.ALLOW_LOCALHOST_WEBHOOKS === '1');
  const store = new AtomicStore(dataPath, createInitialState);
  const sseHub = new SseHub();

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = urlObj.pathname;
      const method = req.method.toUpperCase();
      const state = store.getState();
      ensureSigningKeys(state);

      // Static UI & Widget Routes
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStaticFile(res, 'portal.html');
      }
      if (method === 'GET' && ['/styles.css', '/app.js', '/portal.js', '/widget.js'].includes(pathname)) {
        return serveStaticFile(res, pathname.slice(1));
      }

      // Public Infrastructure & Discovery
      if (method === 'GET' && pathname === '/api/health') {
        return sendJson(res, 200, {
          status: 'ok',
          product: 'EPRForge',
          version: state.meta?.version || '1.0.0',
          auditFreeze: Boolean(state.governance?.globalAuditFreeze),
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(state));
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, renderPrometheusMetrics(state), 'text/plain; version=0.0.4; charset=utf-8');
      }

      // Public Zero-Leakage Widget Summary
      if (method === 'GET' && pathname === '/api/widget/summary') {
        const boms = state.boms || [];
        const regs = (state.registrations || []).filter((r) => r.status === 'ACTIVE');
        const decls = (state.declarations || []).filter((d) => d.status === 'CERTIFIED');
        return sendJson(res, 200, {
          product: 'EPRForge',
          jurisdictionsCovered: regs.map((r) => ({ code: r.jurisdictionCode, uin: r.uin, pro: r.proAuthority })),
          certifiedSkuCount: boms.filter((b) => b.status === 'CERTIFIED').length,
          totalSkuCount: boms.length,
          certifiedDeclarations: decls.length,
          auditFreeze: Boolean(state.governance?.globalAuditFreeze),
        });
      }

      // Real-Time SSE Event Stream
      if (method === 'GET' && pathname === '/api/events') {
        requireAuth(state, req, 'overview:read');
        sseHub.subscribe(req, res);
        return;
      }

      // Public Offline Cert Verifier Helper
      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const result = verifyCertificateWithJwks(body.token, getJwks(state), body.expectedPrefix || null);
        return sendJson(res, 200, result);
      }

      // Overview & Statutory Regimes / Materials
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(state, req, 'overview:read');
        return sendJson(res, 200, computeOverview(state, actor));
      }

      if (method === 'GET' && pathname === '/api/regimes') {
        requireAuth(state, req, 'overview:read');
        return sendJson(res, 200, {
          regimes: listStatutoryRegimes(),
          materials: listMaterialStreams(),
        });
      }

      if (method === 'POST' && pathname === '/api/regimes/calc-fee') {
        requireAuth(state, req, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, calculateEcoModulatedFee(body));
      }

      if (method === 'POST' && pathname === '/api/regimes/de-minimis') {
        requireAuth(state, req, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, evaluateDeMinimis(body));
      }

      if (method === 'POST' && pathname === '/api/regimes/validate-uin') {
        requireAuth(state, req, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateProUinFormat(body.jurisdictionCode, body.uin));
      }

      if (method === 'POST' && pathname === '/api/regimes/lint-bom') {
        requireAuth(state, req, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, lintPackagingBom(body));
      }

      // PRO Registrations
      if (method === 'GET' && pathname === '/api/registrations') {
        const actor = requireAuth(state, req, 'registrations:read');
        const items = (state.registrations || []).filter((r) => canAccessJurisdiction(actor, r.jurisdictionCode));
        return sendJson(res, 200, { registrations: items });
      }

      if (method === 'POST' && pathname === '/api/registrations') {
        const actor = requireAuth(state, req, 'registrations:write');
        const body = await readJsonBody(req);
        if (body.jurisdictionCode) enforceJurisdictionAccess(actor, body.jurisdictionCode);
        const reg = store.mutate((s) => registerProRegistration(s, actor, body));
        sseHub.broadcast('registration.created', { id: reg.id, jurisdictionCode: reg.jurisdictionCode, uin: reg.uin });
        return sendJson(res, 201, { registration: reg });
      }

      // SKU Packaging / WEEE / Battery BOMs
      if (method === 'GET' && pathname === '/api/boms') {
        const actor = requireAuth(state, req, 'boms:read');
        const items = (state.boms || []).filter((b) =>
          (b.targetJurisdictions || []).some((j) => canAccessJurisdiction(actor, j))
        );
        return sendJson(res, 200, { boms: items });
      }

      if (method === 'POST' && pathname === '/api/boms') {
        const actor = requireAuth(state, req, 'boms:write');
        const body = await readJsonBody(req);
        const targets = Array.isArray(body.targetJurisdictions) ? body.targetJurisdictions : ['DE'];
        for (const j of targets) enforceJurisdictionAccess(actor, j);
        const bom = store.mutate((s) => createSkuBom(s, actor, body));
        sseHub.broadcast('bom.created', { id: bom.id, skuCode: bom.skuCode, grade: bom.recyclabilityGrade });
        return sendJson(res, 201, { bom });
      }

      const bomCertMatch = pathname.match(/^\/api\/boms\/([^/]+)\/certify$/);
      if (method === 'POST' && bomCertMatch) {
        const actor = requireAuth(state, req, 'boms:certify');
        const bomId = decodeURIComponent(bomCertMatch[1]);
        const target = (state.boms || []).find((b) => b.id === bomId);
        if (target) enforceJurisdictionAccess(actor, target.primaryJurisdiction);
        const bom = store.mutate((s) => certifySkuBom(s, actor, bomId));
        await dispatchEvent(state, 'bom.certified', { bomId: bom.id, skuCode: bom.skuCode, grade: bom.recyclabilityGrade }, { allowLocalhost: allowLocalhostWebhooks });
        store.save();
        sseHub.broadcast('bom.certified', { id: bom.id, skuCode: bom.skuCode });
        return sendJson(res, 200, { bom });
      }

      // Placed-on-Market Sales Volumes
      if (method === 'GET' && pathname === '/api/sales') {
        const actor = requireAuth(state, req, 'sales:read');
        const items = (state.salesVolumes || []).filter((s) => canAccessJurisdiction(actor, s.jurisdictionCode));
        return sendJson(res, 200, { salesVolumes: items });
      }

      if (method === 'POST' && pathname === '/api/sales') {
        const actor = requireAuth(state, req, 'sales:write');
        const body = await readJsonBody(req);
        if (body.jurisdictionCode) enforceJurisdictionAccess(actor, body.jurisdictionCode);
        const batch = store.mutate((s) => ingestSalesVolume(s, actor, body));
        sseHub.broadcast('sales.ingested', { id: batch.id, jurisdictionCode: batch.jurisdictionCode, skuCode: batch.skuCode });
        return sendJson(res, 201, { salesBatch: batch });
      }

      // PRO Periodic Declarations & GAAP Accrual JEs
      if (method === 'GET' && pathname === '/api/declarations') {
        const actor = requireAuth(state, req, 'declarations:read');
        const items = (state.declarations || []).filter((d) => canAccessJurisdiction(actor, d.jurisdictionCode));
        const jes = (state.journalEntries || []).filter((j) => canAccessJurisdiction(actor, j.jurisdictionCode));
        return sendJson(res, 200, { declarations: items, journalEntries: jes });
      }

      if (method === 'POST' && pathname === '/api/declarations/prepare') {
        const actor = requireAuth(state, req, 'declarations:write');
        const body = await readJsonBody(req);
        if (body.jurisdictionCode) enforceJurisdictionAccess(actor, body.jurisdictionCode);
        const result = store.mutate((s) => prepareDeclaration(s, actor, body));
        sseHub.broadcast('declaration.prepared', { id: result.declaration.id, jurisdictionCode: result.declaration.jurisdictionCode });
        return sendJson(res, 201, result);
      }

      const declCertMatch = pathname.match(/^\/api\/declarations\/([^/]+)\/certify$/);
      if (method === 'POST' && declCertMatch) {
        const actor = requireAuth(state, req, 'declarations:certify');
        const declId = decodeURIComponent(declCertMatch[1]);
        const target = (state.declarations || []).find((d) => d.id === declId);
        if (target) enforceJurisdictionAccess(actor, target.jurisdictionCode);
        const declaration = store.mutate((s) => certifyDeclaration(s, actor, declId));
        await dispatchEvent(state, 'declaration.certified', { declarationId: declaration.id, jurisdictionCode: declaration.jurisdictionCode, reportingPeriod: declaration.reportingPeriod, payableCents: declaration.effectivePayableCents }, { allowLocalhost: allowLocalhostWebhooks });
        store.save();
        sseHub.broadcast('declaration.certified', { id: declaration.id, declarationNumber: declaration.declarationNumber });
        return sendJson(res, 200, { declaration });
      }

      // Programmable Marketplace Delisting Gate (Amazon/Zalando/Kaufland/ERP)
      if (method === 'GET' && pathname === '/api/gate/marketplace') {
        const actor = requireAuth(state, req, 'overview:read');
        const skuCode = urlObj.searchParams.get('skuCode') || '';
        const jurisdictionCode = urlObj.searchParams.get('jurisdictionCode') || 'DE';
        const reportingPeriod = urlObj.searchParams.get('reportingPeriod') || null;
        enforceJurisdictionAccess(actor, jurisdictionCode);
        const gate = evaluateMarketplaceGate(state, { skuCode, jurisdictionCode, reportingPeriod });
        return sendJson(res, 200, gate);
      }

      // Governance Exception Waivers (EPRW1)
      if (method === 'GET' && pathname === '/api/exceptions') {
        const actor = requireAuth(state, req, 'exceptions:read');
        const items = (state.exceptions || []).filter((w) => canAccessJurisdiction(actor, w.jurisdictionCode));
        return sendJson(res, 200, { exceptions: items });
      }

      if (method === 'POST' && pathname === '/api/exceptions') {
        const actor = requireAuth(state, req, 'exceptions:write');
        const body = await readJsonBody(req);
        if (body.jurisdictionCode) enforceJurisdictionAccess(actor, body.jurisdictionCode);
        const waiver = store.mutate((s) => createExceptionWaiver(s, actor, body));
        return sendJson(res, 201, { waiver });
      }

      const waivApproveMatch = pathname.match(/^\/api\/exceptions\/([^/]+)\/approve$/);
      if (method === 'POST' && waivApproveMatch) {
        const actor = requireAuth(state, req, 'exceptions:approve');
        const id = decodeURIComponent(waivApproveMatch[1]);
        const target = (state.exceptions || []).find((w) => w.id === id);
        if (target) enforceJurisdictionAccess(actor, target.jurisdictionCode);
        const waiver = store.mutate((s) => approveExceptionWaiver(s, actor, id));
        return sendJson(res, 200, { waiver });
      }

      const waivRevokeMatch = pathname.match(/^\/api\/exceptions\/([^/]+)\/revoke$/);
      if (method === 'POST' && waivRevokeMatch) {
        const actor = requireAuth(state, req, 'exceptions:approve');
        const id = decodeURIComponent(waivRevokeMatch[1]);
        const target = (state.exceptions || []).find((w) => w.id === id);
        if (target) enforceJurisdictionAccess(actor, target.jurisdictionCode);
        const body = await readJsonBody(req);
        const waiver = store.mutate((s) => revokeExceptionWaiver(s, actor, id, body.reason));
        return sendJson(res, 200, { waiver });
      }

      // Global Regulatory Audit Freeze & Radar & JWKS Rotation
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(state, req, 'governance:freeze');
        const body = await readJsonBody(req);
        const gov = store.mutate((s) => setGlobalAuditFreeze(s, actor, body.enabled, body.reason));
        sseHub.broadcast('governance.freeze', gov);
        return sendJson(res, 200, { governance: gov });
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(state, req, 'radar:run');
        const body = await readJsonBody(req);
        const force = Boolean(body.force) && actor.role === 'ADMIN';
        const radar = store.mutate((s) => runComplianceRadar(s, actor, { asOfDate: body.asOfDate || '2026-12-06', force }));
        await dispatchEvent(state, 'radar.executed', radar.metrics, { allowLocalhost: allowLocalhostWebhooks });
        store.save();
        sseHub.broadcast('radar.executed', radar.metrics);
        return sendJson(res, 200, { radar });
      }

      if (method === 'POST' && pathname === '/api/security/jwks/rotate') {
        const actor = requireAuth(state, req, 'keys:rotate');
        const jwks = store.mutate((s) => rotateSigningKeys(s, actor));
        return sendJson(res, 200, { jwks });
      }

      // 7-Year AES-256-GCM AAD Packaging Spec & PCR Lab Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(state, req, 'vault:read');
        const docs = (state.vault?.documents || [])
          .filter((d) => canAccessJurisdiction(actor, d.jurisdictionCode))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, { activeKekId: state.vault?.activeKekId || null, documents: docs });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(state, req, 'vault:write');
        const body = await readJsonBody(req);
        const jCode = body.jurisdictionCode || 'DE';
        enforceJurisdictionAccess(actor, jCode);
        const doc = store.mutate((s) => storeVaultDocument(s, actor, { ...body, jurisdictionCode: jCode }));
        return sendJson(res, 201, { document: doc });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(state, req, 'vault:rotate');
        const result = store.mutate((s) => rotateVaultKek(s, actor));
        return sendJson(res, 200, result);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        const actor = requireAuth(state, req, 'vault:decrypt');
        const docId = decodeURIComponent(vaultDecryptMatch[1]);
        const target = (state.vault?.documents || []).find((d) => d.id === docId);
        if (target) enforceJurisdictionAccess(actor, target.jurisdictionCode);
        const result = store.mutate((s) => decryptVaultDocument(s, actor, docId));
        return sendJson(res, 200, result);
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(state, req, 'vault:hold');
        const docId = decodeURIComponent(vaultHoldMatch[1]);
        const target = (state.vault?.documents || []).find((d) => d.id === docId);
        if (target) enforceJurisdictionAccess(actor, target.jurisdictionCode);
        const body = await readJsonBody(req);
        const doc = store.mutate((s) => setLegalHold(s, actor, docId, body.enabled, body.reason));
        return sendJson(res, 200, { document: doc });
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(state, req, 'vault:shred');
        const docId = decodeURIComponent(vaultShredMatch[1]);
        const target = (state.vault?.documents || []).find((d) => d.id === docId);
        if (target) enforceJurisdictionAccess(actor, target.jurisdictionCode);
        const body = await readJsonBody(req);
        const doc = store.mutate((s) => shredVaultDocument(s, actor, docId, body.reason));
        return sendJson(res, 200, { document: doc });
      }

      // Zero-Leakage Salted-Scrypt PIN-Gated Supplier Packaging Declaration Portal (/api/portal/*)
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(state, req, 'portal:admin');
        const invites = (state.portalInvites || [])
          .filter((i) => canAccessJurisdiction(actor, i.jurisdictionCode))
          .map(({ pinHash, ...rest }) => rest);
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(state, req, 'portal:admin');
        const body = await readJsonBody(req);
        const jCode = String(body.jurisdictionCode || 'DE').toUpperCase();
        enforceJurisdictionAccess(actor, jCode);
        const pin = String(body.pin || Math.floor(100000 + Math.random() * 900000));
        const invite = store.mutate((s) => {
          const rec = {
            id: randomId('inv'),
            supplierId: String(body.supplierId || randomId('sup')).trim(),
            supplierName: String(body.supplierName || 'Packaging Supplier').trim(),
            jurisdictionCode: jCode,
            contactEmail: String(body.contactEmail || 'compliance@supplier.example').trim(),
            pinHash: hashPin(pin),
            active: true,
            createdBy: actor.email || actor.name,
            createdAt: new Date().toISOString(),
          };
          s.portalInvites.push(rec);
          appendAudit(s, { action: 'portal.invite_created', actor, jurisdictionCode: jCode, targetId: rec.id, details: { supplierId: rec.supplierId } });
          return rec;
        });
        const { pinHash, ...safe } = invite;
        return sendJson(res, 201, { invite: safe, pin });
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        const actor = requireAuth(state, req, 'portal:admin');
        const body = await readJsonBody(req);
        if (!body.jti) return sendJson(res, 400, { error: 'MISSING_JTI', message: 'jti is required' });
        store.mutate((s) => {
          const sec = ensureSigningKeys(s);
          if (!sec.revokedPortalJtis.includes(body.jti)) sec.revokedPortalJtis.push(body.jti);
          appendAudit(s, { action: 'portal.token_revoked', actor, targetId: body.jti, details: { jti: body.jti } });
        });
        return sendJson(res, 200, { revoked: true, jti: body.jti });
      }

      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const invite = (state.portalInvites || []).find((i) => i.id === body.inviteId && i.active);
        if (!invite || !verifyPin(body.pin, invite.pinHash)) {
          return sendJson(res, 401, { error: 'INVALID_PORTAL_CREDENTIALS', message: 'Invalid invite ID or PIN' });
        }
        const issued = issuePortalToken(state, {
          inviteId: invite.id,
          supplierId: invite.supplierId,
          supplierName: invite.supplierName,
          jurisdictionCode: invite.jurisdictionCode,
        });
        return sendJson(res, 200, {
          token: issued.token,
          jti: issued.jti,
          expiresAt: issued.expiresAt,
          supplier: { id: invite.supplierId, name: invite.supplierName, jurisdictionCode: invite.jurisdictionCode },
        });
      }

      if (method === 'GET' && pathname === '/api/portal/summary') {
        const auth = req.headers.authorization || '';
        const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
        const check = verifyPortalToken(state, token);
        if (!check.valid) return sendJson(res, 401, { error: check.code, message: 'Portal session invalid or revoked' });
        const { supplierId, supplierName, jurisdictionCode } = check.payload;
        // Zero-leakage: only expose BOMs belonging to this exact supplierId (no PRO fees, no other suppliers, no internal revenue)
        const scopedBoms = (state.boms || [])
          .filter((b) => b.supplierId === supplierId)
          .map((b) => ({
            id: b.id,
            skuCode: b.skuCode,
            productName: b.productName,
            targetJurisdictions: b.targetJurisdictions,
            totalWeightGrams: b.totalWeightGrams,
            recyclabilityGrade: b.recyclabilityGrade,
            status: b.status,
            components: b.components.map((c) => ({
              layer: c.layer,
              componentName: c.componentName,
              materialCode: c.materialCode,
              weightGrams: c.weightGrams,
              pcrPercent: c.pcrPercent,
              pcrCertRef: c.pcrCertRef,
            })),
            supplierAttestations: b.supplierAttestations || [],
          }));
        return sendJson(res, 200, { supplierId, supplierName, jurisdictionCode, boms: scopedBoms });
      }

      if (method === 'POST' && pathname === '/api/portal/attest') {
        const auth = req.headers.authorization || '';
        const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
        const check = verifyPortalToken(state, token);
        if (!check.valid) return sendJson(res, 401, { error: check.code, message: 'Portal session invalid or revoked' });
        const body = await readJsonBody(req);
        const bom = (state.boms || []).find((b) => b.id === body.bomId || b.skuCode === String(body.skuCode || '').toUpperCase());
        if (!bom) return sendJson(res, 404, { error: 'BOM_NOT_FOUND', message: 'Target SKU BOM not found' });
        if (bom.supplierId !== check.payload.supplierId) {
          return sendJson(res, 403, { error: 'PORTAL_SUPPLIER_ISOLATION', message: 'Supplier portal cannot access or attest another supplier SKU' });
        }
        const attestation = store.mutate((s) => {
          const target = s.boms.find((b) => b.id === bom.id);
          if (!Array.isArray(target.supplierAttestations)) target.supplierAttestations = [];
          const rec = {
            id: randomId('att'),
            supplierId: check.payload.supplierId,
            supplierName: check.payload.supplierName,
            pcrCertRef: String(body.pcrCertRef || '').trim(),
            labAccreditation: String(body.labAccreditation || 'ISO/IEC 17025').trim(),
            notes: String(body.notes || 'Supplier material weight & PCR composition verified').trim(),
            submittedAt: new Date().toISOString(),
          };
          target.supplierAttestations.push(rec);
          appendAudit(s, {
            action: 'portal.supplier_attestation_submitted',
            actor: { id: check.payload.supplierId, name: check.payload.supplierName, role: 'SUPPLIER_PORTAL' },
            jurisdictionCode: target.primaryJurisdiction,
            targetId: target.id,
            details: { skuCode: target.skuCode, pcrCertRef: rec.pcrCertRef },
          });
          return rec;
        });
        return sendJson(res, 201, { attestation });
      }

      // Webhooks & Replay
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(state, req, 'webhooks:read');
        return sendJson(res, 200, {
          webhooks: state.webhooks || [],
          deliveries: (state.webhookDeliveries || []).slice(-50),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(state, req, 'webhooks:write');
        const body = await readJsonBody(req);
        const webhook = store.mutate((s) =>
          createWebhookEndpoint(s, actor, body, { allowLocalhost: allowLocalhostWebhooks })
        );
        return sendJson(res, 201, { webhook });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(state, req, 'webhooks:write');
        const whId = decodeURIComponent(whRotateMatch[1]);
        const webhook = store.mutate((s) => rotateWebhookSecret(s, actor, whId));
        return sendJson(res, 200, { webhook });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(state, req, 'webhooks:write');
        const deliveryId = decodeURIComponent(whReplayMatch[1]);
        const delivery = await replayDelivery(state, actor, deliveryId, { allowLocalhost: allowLocalhostWebhooks });
        store.save();
        return sendJson(res, 200, { delivery });
      }

      // Audit Chain & Exports
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(state, req, 'audit:read');
        const chain = verifyAuditChain(state.auditLog || []);
        const entries = (state.auditLog || []).filter(
          (e) => !e.jurisdictionCode || canAccessJurisdiction(actor, e.jurisdictionCode)
        );
        return sendJson(res, 200, { chain, entries: entries.slice(-200) });
      }

      if (method === 'GET' && pathname === '/api/exports/boms.csv') {
        const actor = requireAuth(state, req, 'exports:read');
        return sendText(res, 200, exportBomsCsv(state, actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="eprforge-boms.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/sales.csv') {
        const actor = requireAuth(state, req, 'exports:read');
        return sendText(res, 200, exportSalesCsv(state, actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="eprforge-sales.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/declarations.csv') {
        const actor = requireAuth(state, req, 'exports:read');
        return sendText(res, 200, exportDeclarationsCsv(state, actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="eprforge-declarations.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/journal-entries.csv') {
        const actor = requireAuth(state, req, 'exports:read');
        return sendText(res, 200, exportJournalEntriesCsv(state, actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="eprforge-journal-entries.csv"',
        });
      }

      const dossierMatch = pathname.match(/^\/api\/exports\/pro-dossier\/([^/]+)$/);
      if (method === 'GET' && dossierMatch) {
        const actor = requireAuth(state, req, 'exports:read');
        const declId = decodeURIComponent(dossierMatch[1]);
        const decl = (state.declarations || []).find((d) => d.id === declId);
        if (!decl) return sendJson(res, 404, { error: 'DECLARATION_NOT_FOUND', message: 'Declaration not found' });
        enforceJurisdictionAccess(actor, decl.jurisdictionCode);
        return sendText(res, 200, exportProDeclarationDossierText(state, decl), 'text/plain; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/exports/audit-pack.html') {
        const actor = requireAuth(state, req, 'exports:read');
        return sendText(res, 200, exportAuditPackHtml(state, actor), 'text/html; charset=utf-8');
      }

      return sendJson(res, 404, { error: 'NOT_FOUND', message: `Route ${method} ${pathname} not found` });
    } catch (err) {
      const status = err.status || 500;
      const code = err.code || 'INTERNAL_SERVER_ERROR';
      sendJson(res, status, { error: code, message: err.message, details: err.details || undefined });
    }
  });

  server.on('close', () => {
    sseHub.closeAll();
  });

  server._store = store;
  server._sseHub = sseHub;
  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3086);
  const host = process.env.HOST || '127.0.0.1';
  const server = createAppServer();
  server.listen(port, host, () => {
    console.log(`EPRForge listening on http://${host}:${port}`);
  });
}

module.exports = { createAppServer };
