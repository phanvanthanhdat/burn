'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const {
  randomId,
  assertNoPrototypePollution,
  hasPermission,
  canAccessRegion,
  actorLabel,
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
  STATUTORY_REGIMES,
  MINERALS_CATALOG,
  COVERED_COUNTRIES,
  CAHRA_COUNTRIES,
  evaluateEuImportThresholds,
  calculateBomMineralRollup,
  lintDeclaration,
} = require('./smelter-engine');
const {
  registerProduct,
  registerSupplier,
  registerSmelter,
  certifySmelter,
  submitDeclaration,
  certifyDeclaration,
  createSmelterCap,
  verifyCapClosure,
} = require('./cmrt-engine');
const {
  evaluateProductCompliance,
  evaluateSupplyChainGate,
  computeOecd5StepScore,
  submitFormSdFiling,
  certifyFormSdFiling,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  setAuditFreeze,
  runPostureRadar,
} = require('./form-sd-engine');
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
  exportSmeltersCsv,
  exportDeclarationsCsv,
  exportBomRollupCsv,
  exportJournalEntriesCsv,
  exportFormSdDossierText,
  exportAuditPackHtml,
  exportPrometheusMetrics,
} = require('./exporters');
const { createInitialState } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error('Request payload too large');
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
        const parseErr = new Error('Malformed JSON request body');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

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

function sendRaw(res, status, contentType, body, extraHeaders = {}) {
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': contentType,
    ...extraHeaders,
  });
  res.end(body);
}

function serveStaticFile(res, relPath) {
  const safePath = path.normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, '');
  const absPath = path.join(PUBLIC_DIR, safePath);
  if (!absPath.startsWith(PUBLIC_DIR) || !fs.existsSync(absPath)) {
    return false;
  }
  const ext = path.extname(absPath).toLowerCase();
  const content = fs.readFileSync(absPath);
  const extra = {};
  if (safePath === 'widget.js') {
    extra['Access-Control-Allow-Origin'] = '*';
  }
  sendRaw(res, 200, MIME_TYPES[ext] || 'application/octet-stream', content, extra);
  return true;
}

function authenticateApiKey(state, req) {
  const headerKey = req.headers['x-api-key'];
  const auth = req.headers.authorization || '';
  const bearerKey = auth.startsWith('Bearer ') ? auth.slice(7).trim() : null;
  const candidate = (headerKey || bearerKey || '').trim();
  if (!candidate) return null;
  return (state.apiKeys || []).find((k) => k.key === candidate) || null;
}

function requireAuthAndPerm(state, req, perm) {
  const actor = authenticateApiKey(state, req);
  if (!actor) {
    const err = new Error('Missing or invalid API key');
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

function enforceRegionAccess(actor, regionCode) {
  if (!canAccessRegion(actor, regionCode)) {
    const err = new Error(`Region-scoped RBAC violation: role ${actor.role} cannot access region ${regionCode}`);
    err.status = 403;
    err.code = 'REGION_SCOPE_FORBIDDEN';
    throw err;
  }
}

function createApp(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'conflictforge-state.json');
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  function emitLive(eventName, payload) {
    sseHub.broadcast(eventName, payload);
    const state = store.getState();
    dispatchEvent(state, eventName, payload, { allowLocalhost: allowLocalhostWebhooks })
      .then(() => store.save())
      .catch(() => {});
  }

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = urlObj.pathname;
      const method = req.method.toUpperCase();
      const state = store.getState();
      ensureSigningKeys(state);

      // --- PUBLIC ROUTES & STATIC UI ---
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        if (serveStaticFile(res, 'index.html')) return;
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        if (serveStaticFile(res, 'portal.html')) return;
      }
      if (method === 'GET' && ['/styles.css', '/app.js', '/portal.js', '/widget.js'].includes(pathname)) {
        if (serveStaticFile(res, pathname.slice(1))) return;
      }

      if (method === 'GET' && pathname === '/api/health') {
        return sendJson(res, 200, {
          ok: true,
          service: 'ConflictForge',
          version: state.meta?.version || '1.0.0',
          auditFreezeActive: Boolean(state.governance?.auditFreeze?.active),
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && (pathname === '/.well-known/jwks.json' || pathname === '/.well-known/conflictforge-keys.json')) {
        return sendJson(res, 200, getJwks(state), { 'Access-Control-Allow-Origin': '*' });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendRaw(res, 200, 'text/plain; version=0.0.4; charset=utf-8', exportPrometheusMetrics(state));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const year = Number(urlObj.searchParams.get('year') || 2026);
        const scorecard = computeOecd5StepScore(state, year);
        const sm = state.smelters || [];
        return sendJson(
          res,
          200,
          {
            service: 'ConflictForge',
            reportingYear: year,
            oecdReadinessPct: scorecard.scorePct,
            productsPassingGate: scorecard.productsPassingGate,
            productsTotal: scorecard.productsEvaluated,
            rmapConformantSmelters: sm.filter((s) => s.rmapStatus === 'RMAP_CONFORMANT').length,
            totalTrackedSmelters: sm.length,
            filingStatus: scorecard.filingStatus,
            auditFreezeActive: Boolean(state.governance?.auditFreeze?.active),
          },
          { 'Access-Control-Allow-Origin': '*' }
        );
      }

      // --- EXTERNAL SUPPLIER PORTAL AUTH & SCOPED ROUTES ---
      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const inviteId = String(body.inviteId || '').trim();
        const pin = String(body.pin || '').trim();
        const invite = (state.portalInvites || []).find((i) => i.id === inviteId && i.active);
        if (!invite || !verifyPin(pin, invite.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid invite ID or PIN', code: 'INVALID_PORTAL_CREDENTIALS' });
        }
        const issued = issuePortalToken(state, {
          inviteId: invite.id,
          supplierId: invite.supplierId,
          supplierCode: invite.supplierCode,
          regionCode: invite.regionCode,
        });
        store.mutate((s) => {
          appendAudit(s, {
            action: 'portal.supplier_login',
            actor: { id: invite.supplierId, name: invite.supplierName, role: 'PORTAL_SUPPLIER' },
            regionCode: invite.regionCode,
            targetId: invite.id,
            details: { supplierCode: invite.supplierCode, jti: issued.jti },
          });
        });
        return sendJson(res, 200, {
          token: issued.token,
          jti: issued.jti,
          expiresAt: issued.expiresAt,
          supplier: {
            id: invite.supplierId,
            supplierCode: invite.supplierCode,
            supplierName: invite.supplierName,
            regionCode: invite.regionCode,
          },
        });
      }

      if (pathname === '/api/portal/workspace' || pathname === '/api/portal/declarations') {
        const auth = req.headers.authorization || '';
        const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
        const verified = verifyPortalToken(state, token);
        if (!verified.valid) {
          return sendJson(res, 401, { error: 'Portal token rejected', code: verified.code });
        }
        const claims = verified.payload;

        if (method === 'GET' && pathname === '/api/portal/workspace') {
          const requestedSup = urlObj.searchParams.get('supplierId');
          if (requestedSup && requestedSup !== claims.supplierId) {
            return sendJson(res, 403, {
              error: 'Cross-supplier access forbidden',
              code: 'PORTAL_SUPPLIER_ISOLATION',
            });
          }
          const supplier = (state.suppliers || []).find((s) => s.id === claims.supplierId);
          const declarations = (state.declarations || []).filter((d) => d.supplierId === claims.supplierId);
          const caps = (state.caps || []).filter((c) => c.supplierId === claims.supplierId);
          const smelterDirectory = (state.smelters || []).map((s) => ({
            cid: s.cid,
            name: s.name,
            mineral: s.mineral,
            countryCode: s.countryCode,
            rmapStatus: s.rmapStatus,
          }));
          return sendJson(res, 200, {
            supplier: supplier
              ? {
                  id: supplier.id,
                  supplierCode: supplier.supplierCode,
                  name: supplier.name,
                  regionCode: supplier.regionCode,
                  inScopeMinerals: supplier.inScopeMinerals,
                }
              : null,
            declarations,
            caps,
            smelterDirectory,
          });
        }

        if (method === 'POST' && pathname === '/api/portal/declarations') {
          const body = await readJsonBody(req);
          if (body.supplierId && body.supplierId !== claims.supplierId) {
            return sendJson(res, 403, {
              error: 'Cannot submit CMRT/EMRT declaration for another supplier',
              code: 'PORTAL_SUPPLIER_ISOLATION',
            });
          }
          const portalActor = {
            id: `portal:${claims.supplierId}`,
            name: claims.supplierCode,
            email: `portal@${claims.supplierCode.toLowerCase()}.local`,
            role: 'PORTAL_SUPPLIER',
          };
          const created = store.mutate((s) =>
            submitDeclaration(s, portalActor, {
              ...body,
              supplierId: claims.supplierId,
              submittedVia: 'PORTAL',
            })
          );
          emitLive('declaration.submitted', {
            declarationId: created.id,
            supplierCode: created.supplierCode,
            reportingYear: created.reportingYear,
            via: 'PORTAL',
          });
          return sendJson(res, 201, { declaration: created });
        }
      }

      // --- LIVE SSE STREAM ---
      if (method === 'GET' && pathname === '/api/events') {
        requireAuthAndPerm(state, req, 'overview:read');
        sseHub.subscribe(req, res);
        return;
      }

      // --- OVERVIEW & REFERENCE CATALOGS ---
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuthAndPerm(state, req, 'overview:read');
        const year = Number(urlObj.searchParams.get('year') || 2026);
        const scorecard = computeOecd5StepScore(state, year, actor);
        const suppliers = (state.suppliers || []).filter((s) => canAccessRegion(actor, s.regionCode));
        const smelters = state.smelters || [];
        return sendJson(res, 200, {
          reportingYear: year,
          actor: { id: actor.id, name: actor.name, role: actor.role, regionScope: actor.regionScope },
          auditFreeze: state.governance?.auditFreeze || { active: false },
          kpis: {
            productsTotal: scorecard.productsEvaluated,
            productsPassingGate: scorecard.productsPassingGate,
            productsBlockedGate: scorecard.productsBlockedGate,
            suppliersTotal: suppliers.length,
            smeltersTotal: smelters.length,
            rmapConformantSmelters: smelters.filter((s) => s.rmapStatus === 'RMAP_CONFORMANT').length,
            uflpaFlaggedSmelters: smelters.filter((s) => s.rmapStatus === 'UFLPA_ENTITY_LIST' || s.uflpaPresumption).length,
            sanctionedSmelters: smelters.filter((s) => s.rmapStatus === 'HIGH_RISK_SANCTIONED').length,
            declarationsCertified: scorecard.declarationsCertified,
            declarationsTotal: scorecard.declarationsTotal,
            openCaps: scorecard.openCaps,
            oecdReadinessPct: scorecard.scorePct,
          },
          scorecard,
          regimes: STATUTORY_REGIMES,
          mineralsCatalog: MINERALS_CATALOG,
          coveredCountries: [...COVERED_COUNTRIES],
          cahraCountries: [...CAHRA_COUNTRIES],
        });
      }

      // --- DETERMINISTIC CALCULATORS & ZERO-EVAL LINTER ---
      if (method === 'POST' && pathname === '/api/calculators/bom-rollup') {
        requireAuthAndPerm(state, req, 'products:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, calculateBomMineralRollup(body));
      }

      if (method === 'POST' && pathname === '/api/calculators/eu-thresholds') {
        requireAuthAndPerm(state, req, 'products:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, evaluateEuImportThresholds(body));
      }

      if (method === 'POST' && pathname === '/api/declarations/lint') {
        requireAuthAndPerm(state, req, 'declarations:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, lintDeclaration(body, state.smelters || [], state.caps || []));
      }

      // --- PRODUCTS & BOMs ---
      if (method === 'GET' && pathname === '/api/products') {
        const actor = requireAuthAndPerm(state, req, 'products:read');
        const year = Number(urlObj.searchParams.get('year') || 2026);
        const list = (state.products || [])
          .filter((p) => canAccessRegion(actor, p.regionCode))
          .map((p) => ({
            ...p,
            compliance: evaluateProductCompliance(state, p, year),
          }));
        return sendJson(res, 200, { products: list });
      }

      if (method === 'POST' && pathname === '/api/products') {
        const actor = requireAuthAndPerm(state, req, 'products:write');
        const body = await readJsonBody(req);
        enforceRegionAccess(actor, body.regionCode || 'US');
        const product = store.mutate((s) => registerProduct(s, actor, body));
        emitLive('product.registered', { productId: product.id, sku: product.sku, regionCode: product.regionCode });
        return sendJson(res, 201, { product });
      }

      // --- SUPPLIERS ---
      if (method === 'GET' && pathname === '/api/suppliers') {
        const actor = requireAuthAndPerm(state, req, 'suppliers:read');
        const list = (state.suppliers || []).filter((s) => canAccessRegion(actor, s.regionCode));
        return sendJson(res, 200, { suppliers: list });
      }

      if (method === 'POST' && pathname === '/api/suppliers') {
        const actor = requireAuthAndPerm(state, req, 'suppliers:write');
        const body = await readJsonBody(req);
        enforceRegionAccess(actor, body.regionCode || 'US');
        const supplier = store.mutate((s) => registerSupplier(s, actor, body));
        emitLive('supplier.registered', { supplierId: supplier.id, supplierCode: supplier.supplierCode });
        return sendJson(res, 201, { supplier });
      }

      // --- RMI SMELTERS ---
      if (method === 'GET' && pathname === '/api/smelters') {
        requireAuthAndPerm(state, req, 'smelters:read');
        return sendJson(res, 200, { smelters: state.smelters || [] });
      }

      if (method === 'POST' && pathname === '/api/smelters') {
        const actor = requireAuthAndPerm(state, req, 'smelters:write');
        const body = await readJsonBody(req);
        const smelter = store.mutate((s) => registerSmelter(s, actor, body));
        emitLive('smelter.registered', { smelterId: smelter.id, cid: smelter.cid, rmapStatus: smelter.rmapStatus });
        return sendJson(res, 201, { smelter });
      }

      const smCertMatch = pathname.match(/^\/api\/smelters\/([^/]+)\/certify$/);
      if (method === 'POST' && smCertMatch) {
        const actor = requireAuthAndPerm(state, req, 'smelters:certify');
        const body = await readJsonBody(req);
        const smelter = store.mutate((s) => certifySmelter(s, actor, decodeURIComponent(smCertMatch[1]), body));
        emitLive('smelter.certified', { smelterId: smelter.id, cid: smelter.cid, rmapStatus: smelter.rmapStatus });
        return sendJson(res, 200, { smelter });
      }

      // --- CMRT / EMRT DECLARATIONS ---
      if (method === 'GET' && pathname === '/api/declarations') {
        const actor = requireAuthAndPerm(state, req, 'declarations:read');
        const list = (state.declarations || []).filter((d) => canAccessRegion(actor, d.regionCode));
        return sendJson(res, 200, { declarations: list });
      }

      if (method === 'POST' && pathname === '/api/declarations') {
        const actor = requireAuthAndPerm(state, req, 'declarations:write');
        const body = await readJsonBody(req);
        const sup = (state.suppliers || []).find(
          (x) => x.id === body.supplierId || x.supplierCode === String(body.supplierCode || '').toUpperCase()
        );
        if (sup) enforceRegionAccess(actor, sup.regionCode);
        const declaration = store.mutate((s) => submitDeclaration(s, actor, body));
        emitLive('declaration.submitted', {
          declarationId: declaration.id,
          supplierCode: declaration.supplierCode,
          reportingYear: declaration.reportingYear,
        });
        return sendJson(res, 201, { declaration });
      }

      const declCertMatch = pathname.match(/^\/api\/declarations\/([^/]+)\/certify$/);
      if (method === 'POST' && declCertMatch) {
        const actor = requireAuthAndPerm(state, req, 'declarations:certify');
        const existing = (state.declarations || []).find((d) => d.id === decodeURIComponent(declCertMatch[1]));
        if (existing) enforceRegionAccess(actor, existing.regionCode);
        const declaration = store.mutate((s) => certifyDeclaration(s, actor, decodeURIComponent(declCertMatch[1])));
        emitLive('declaration.certified', {
          declarationId: declaration.id,
          supplierCode: declaration.supplierCode,
          reportingYear: declaration.reportingYear,
        });
        return sendJson(res, 200, { declaration });
      }

      // --- 90-DAY SMELTER TRANSITION CAPs ---
      if (method === 'GET' && pathname === '/api/caps') {
        const actor = requireAuthAndPerm(state, req, 'caps:read');
        const list = (state.caps || []).filter((c) => canAccessRegion(actor, c.regionCode));
        return sendJson(res, 200, { caps: list });
      }

      if (method === 'POST' && pathname === '/api/caps') {
        const actor = requireAuthAndPerm(state, req, 'caps:write');
        const body = await readJsonBody(req);
        const sup = (state.suppliers || []).find((x) => x.id === body.supplierId);
        if (sup) enforceRegionAccess(actor, sup.regionCode);
        const cap = store.mutate((s) => createSmelterCap(s, actor, body));
        emitLive('cap.created', { capId: cap.id, smelterCid: cap.smelterCid, supplierCode: cap.supplierCode });
        return sendJson(res, 201, { cap });
      }

      const capVerifyMatch = pathname.match(/^\/api\/caps\/([^/]+)\/verify$/);
      if (method === 'POST' && capVerifyMatch) {
        const actor = requireAuthAndPerm(state, req, 'caps:certify');
        const body = await readJsonBody(req);
        const existing = (state.caps || []).find((c) => c.id === decodeURIComponent(capVerifyMatch[1]));
        if (existing) enforceRegionAccess(actor, existing.regionCode);
        const cap = store.mutate((s) => verifyCapClosure(s, actor, decodeURIComponent(capVerifyMatch[1]), body));
        emitLive('cap.verified_closed', { capId: cap.id, smelterCid: cap.smelterCid });
        return sendJson(res, 200, { cap });
      }

      // --- SEC FORM SD / EU 2017/821 FILINGS & GATE ---
      if (method === 'GET' && pathname === '/api/form-sd') {
        const actor = requireAuthAndPerm(state, req, 'formsd:read');
        const year = Number(urlObj.searchParams.get('year') || 2026);
        return sendJson(res, 200, {
          filings: state.formSdFilings || [],
          scorecard: computeOecd5StepScore(state, year, actor),
          journalEntries: state.journalEntries || [],
        });
      }

      if (method === 'POST' && pathname === '/api/form-sd') {
        const actor = requireAuthAndPerm(state, req, 'formsd:write');
        const body = await readJsonBody(req);
        const filing = store.mutate((s) => submitFormSdFiling(s, actor, body));
        emitLive('formsd.draft_created', { filingId: filing.id, reportingYear: filing.reportingYear });
        return sendJson(res, 201, { filing });
      }

      const fsdCertMatch = pathname.match(/^\/api\/form-sd\/([^/]+)\/certify$/);
      if (method === 'POST' && fsdCertMatch) {
        const actor = requireAuthAndPerm(state, req, 'formsd:certify');
        const body = await readJsonBody(req);
        const filing = store.mutate((s) => certifyFormSdFiling(s, actor, decodeURIComponent(fsdCertMatch[1]), body));
        emitLive('formsd.certified_locked', { filingId: filing.id, reportingYear: filing.reportingYear });
        return sendJson(res, 200, { filing });
      }

      if (method === 'GET' && pathname === '/api/gate/release') {
        const actor = requireAuthAndPerm(state, req, 'products:read');
        const productSku = urlObj.searchParams.get('productSku') || urlObj.searchParams.get('sku');
        const year = Number(urlObj.searchParams.get('year') || 2026);
        if (!productSku) {
          return sendJson(res, 400, { error: 'productSku query param is required', code: 'MISSING_PRODUCT_SKU' });
        }
        const result = evaluateSupplyChainGate(state, { productSku, reportingYear: year });
        enforceRegionAccess(actor, result.regionCode);
        return sendJson(res, 200, result);
      }

      // --- WAIVERS, AUDIT FREEZE & POSTURE RADAR ---
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuthAndPerm(state, req, 'waivers:read');
        const list = (state.waivers || []).filter((w) => canAccessRegion(actor, w.regionCode));
        return sendJson(res, 200, { waivers: list });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuthAndPerm(state, req, 'waivers:write');
        const body = await readJsonBody(req);
        const waiver = store.mutate((s) => requestWaiver(s, actor, body));
        emitLive('waiver.requested', { waiverId: waiver.id, waiverType: waiver.waiverType });
        return sendJson(res, 201, { waiver });
      }

      const waivAppMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waivAppMatch) {
        const actor = requireAuthAndPerm(state, req, 'waivers:approve');
        const existing = (state.waivers || []).find((w) => w.id === decodeURIComponent(waivAppMatch[1]));
        if (existing) enforceRegionAccess(actor, existing.regionCode);
        const waiver = store.mutate((s) => approveWaiver(s, actor, decodeURIComponent(waivAppMatch[1])));
        emitLive('waiver.approved', { waiverId: waiver.id, waiverType: waiver.waiverType });
        return sendJson(res, 200, { waiver });
      }

      const waivRevMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && waivRevMatch) {
        const actor = requireAuthAndPerm(state, req, 'waivers:approve');
        const body = await readJsonBody(req);
        const existing = (state.waivers || []).find((w) => w.id === decodeURIComponent(waivRevMatch[1]));
        if (existing) enforceRegionAccess(actor, existing.regionCode);
        const waiver = store.mutate((s) => revokeWaiver(s, actor, decodeURIComponent(waivRevMatch[1]), body.reason));
        emitLive('waiver.revoked', { waiverId: waiver.id });
        return sendJson(res, 200, { waiver });
      }

      if (method === 'POST' && pathname === '/api/governance/audit-freeze') {
        const actor = requireAuthAndPerm(state, req, 'governance:freeze');
        const body = await readJsonBody(req);
        const auditFreeze = store.mutate((s) => setAuditFreeze(s, actor, body.active, body.reason));
        emitLive('governance.audit_freeze_changed', auditFreeze);
        return sendJson(res, 200, { auditFreeze });
      }

      if (method === 'POST' && pathname === '/api/radar/sweep') {
        const actor = requireAuthAndPerm(state, req, 'radar:run');
        const body = await readJsonBody(req);
        const sweep = store.mutate((s) => runPostureRadar(s, actor, body));
        emitLive('radar.posture_sweep_completed', { radarId: sweep.id, oecdScorePct: sweep.oecdScorePct });
        return sendJson(res, 200, { sweep });
      }

      // --- 7-YEAR AES-256-GCM AAD EVIDENCE VAULT ---
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuthAndPerm(state, req, 'vault:read');
        const docs = (state.vault?.documents || [])
          .filter((d) => canAccessRegion(actor, d.regionCode))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, {
          activeKekId: state.vault?.activeKekId || null,
          totalKeks: (state.vault?.keks || []).length,
          documents: docs,
        });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuthAndPerm(state, req, 'vault:write');
        const body = await readJsonBody(req);
        let regionCode = body.regionCode;
        if (!regionCode && body.supplierId) {
          const sup = (state.suppliers || []).find((s) => s.id === body.supplierId);
          if (sup) regionCode = sup.regionCode;
        }
        enforceRegionAccess(actor, regionCode || 'US');
        const doc = store.mutate((s) => storeVaultDocument(s, actor, { ...body, regionCode }));
        return sendJson(res, 201, { document: doc });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuthAndPerm(state, req, 'vault:rotate');
        const result = store.mutate((s) => rotateVaultKek(s, actor));
        return sendJson(res, 200, result);
      }

      const vaultDecMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecMatch) {
        const actor = requireAuthAndPerm(state, req, 'vault:decrypt');
        const target = (state.vault?.documents || []).find((d) => d.id === decodeURIComponent(vaultDecMatch[1]));
        if (target) enforceRegionAccess(actor, target.regionCode);
        const result = store.mutate((s) => decryptVaultDocument(s, actor, decodeURIComponent(vaultDecMatch[1])));
        return sendJson(res, 200, result);
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuthAndPerm(state, req, 'vault:hold');
        const body = await readJsonBody(req);
        const target = (state.vault?.documents || []).find((d) => d.id === decodeURIComponent(vaultHoldMatch[1]));
        if (target) enforceRegionAccess(actor, target.regionCode);
        const doc = store.mutate((s) => setLegalHold(s, actor, decodeURIComponent(vaultHoldMatch[1]), body.enabled, body.reason));
        return sendJson(res, 200, { document: doc });
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuthAndPerm(state, req, 'vault:shred');
        const target = (state.vault?.documents || []).find((d) => d.id === decodeURIComponent(vaultShredMatch[1]));
        if (target) enforceRegionAccess(actor, target.regionCode);
        const doc = store.mutate((s) => shredVaultDocument(s, actor, decodeURIComponent(vaultShredMatch[1])));
        return sendJson(res, 200, { document: doc });
      }

      // --- ADMIN PORTAL INVITES & JTI REVOCATION (NOT SHADOWED BY EXTERNAL PORTAL GUARD) ---
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuthAndPerm(state, req, 'portal:admin');
        const invites = (state.portalInvites || [])
          .filter((i) => canAccessRegion(actor, i.regionCode))
          .map(({ pinHash, ...rest }) => rest);
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuthAndPerm(state, req, 'portal:admin');
        const body = await readJsonBody(req);
        const sup = (state.suppliers || []).find((s) => s.id === body.supplierId);
        if (!sup) {
          return sendJson(res, 404, { error: 'Supplier not found', code: 'SUPPLIER_NOT_FOUND' });
        }
        enforceRegionAccess(actor, sup.regionCode);
        const pin = String(body.pin || Math.floor(100000 + Math.random() * 900000));
        const invite = {
          id: randomId('inv'),
          supplierId: sup.id,
          supplierCode: sup.supplierCode,
          supplierName: sup.name,
          regionCode: sup.regionCode,
          contactEmail: String(body.contactEmail || sup.contactEmail).trim(),
          pinHash: hashPin(pin),
          active: true,
          createdBy: actorLabel(actor),
          createdAt: new Date().toISOString(),
        };
        store.mutate((s) => {
          if (!Array.isArray(s.portalInvites)) s.portalInvites = [];
          s.portalInvites.push(invite);
          appendAudit(s, {
            action: 'portal.invite_created',
            actor,
            regionCode: sup.regionCode,
            targetId: invite.id,
            details: { supplierCode: sup.supplierCode },
          });
        });
        const { pinHash, ...safe } = invite;
        return sendJson(res, 201, { invite: safe, oneTimePin: pin });
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        const actor = requireAuthAndPerm(state, req, 'portal:admin');
        const body = await readJsonBody(req);
        const jti = String(body.jti || '').trim();
        if (!jti) {
          return sendJson(res, 400, { error: 'jti is required', code: 'MISSING_JTI' });
        }
        store.mutate((s) => {
          const sec = ensureSigningKeys(s);
          if (!sec.revokedPortalJtis.includes(jti)) sec.revokedPortalJtis.push(jti);
          appendAudit(s, {
            action: 'portal.token_revoked',
            actor,
            targetId: jti,
            details: { jti },
          });
        });
        return sendJson(res, 200, { revoked: true, jti });
      }

      // --- CRYPTO KEYS & CERTIFICATE VERIFICATION ---
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuthAndPerm(state, req, 'keys:rotate');
        const jwks = store.mutate((s) => rotateSigningKeys(s, actor));
        return sendJson(res, 200, { jwks });
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        requireAuthAndPerm(state, req, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, verifyCertificateWithJwks(body.token, getJwks(state), body.expectedPrefix || null));
      }

      // --- WEBHOOKS ---
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuthAndPerm(state, req, 'webhooks:read');
        return sendJson(res, 200, {
          webhooks: state.webhooks || [],
          deliveries: (state.webhookDeliveries || []).slice(-50),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuthAndPerm(state, req, 'webhooks:write');
        const body = await readJsonBody(req);
        const webhook = store.mutate((s) =>
          createWebhookEndpoint(s, actor, body, { allowLocalhost: allowLocalhostWebhooks })
        );
        return sendJson(res, 201, { webhook });
      }

      const whRotMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotMatch) {
        const actor = requireAuthAndPerm(state, req, 'webhooks:write');
        const webhook = store.mutate((s) => rotateWebhookSecret(s, actor, decodeURIComponent(whRotMatch[1])));
        return sendJson(res, 200, { webhook });
      }

      const whRepMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whRepMatch) {
        const actor = requireAuthAndPerm(state, req, 'webhooks:write');
        const delivery = await replayDelivery(state, actor, decodeURIComponent(whRepMatch[1]), {
          allowLocalhost: allowLocalhostWebhooks,
        });
        store.save();
        return sendJson(res, 200, { delivery });
      }

      // --- EXPORTS (CSV, SEC FORM SD TEXT DOSSIER, A4 HTML AUDIT PACK) ---
      if (method === 'GET' && pathname === '/api/exports/smelters.csv') {
        requireAuthAndPerm(state, req, 'exports:read');
        return sendRaw(res, 200, 'text/csv; charset=utf-8', exportSmeltersCsv(state), {
          'Content-Disposition': 'attachment; filename="conflictforge-smelters.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/declarations.csv') {
        const actor = requireAuthAndPerm(state, req, 'exports:read');
        return sendRaw(res, 200, 'text/csv; charset=utf-8', exportDeclarationsCsv(state, actor), {
          'Content-Disposition': 'attachment; filename="conflictforge-declarations.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/bom-rollup.csv') {
        const actor = requireAuthAndPerm(state, req, 'exports:read');
        const year = Number(urlObj.searchParams.get('year') || 2026);
        return sendRaw(res, 200, 'text/csv; charset=utf-8', exportBomRollupCsv(state, actor, year), {
          'Content-Disposition': 'attachment; filename="conflictforge-bom-rollup.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/journal-entries.csv') {
        requireAuthAndPerm(state, req, 'exports:read');
        return sendRaw(res, 200, 'text/csv; charset=utf-8', exportJournalEntriesCsv(state), {
          'Content-Disposition': 'attachment; filename="conflictforge-journal-entries.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/reports/form-sd-dossier') {
        const actor = requireAuthAndPerm(state, req, 'exports:read');
        const year = Number(urlObj.searchParams.get('year') || 2026);
        return sendRaw(res, 200, 'text/plain; charset=utf-8', exportFormSdDossierText(state, actor, year));
      }

      if (method === 'GET' && pathname === '/api/reports/audit-pack.html') {
        const actor = requireAuthAndPerm(state, req, 'exports:read');
        const year = Number(urlObj.searchParams.get('year') || 2026);
        return sendRaw(res, 200, 'text/html; charset=utf-8', exportAuditPackHtml(state, actor, year));
      }

      // --- TAMPER-EVIDENT AUDIT LOG ---
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuthAndPerm(state, req, 'audit:read');
        const entries = (state.auditLog || []).filter((e) => !e.regionCode || canAccessRegion(actor, e.regionCode));
        return sendJson(res, 200, {
          verification: verifyAuditChain(state.auditLog || []),
          entries: entries.slice(-100),
        });
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal server error',
        code: err.code || 'INTERNAL_ERROR',
        details: err.details || undefined,
      });
    }
  });

  return {
    server,
    store,
    sseHub,
    close() {
      sseHub.closeAll();
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3088);
  const app = createApp({
    dataFile: process.env.CONFLICTFORGE_DATA_FILE,
    allowLocalhostWebhooks: process.env.CONFLICTFORGE_ALLOW_LOCALHOST_WEBHOOKS === 'true',
  });
  app.server.listen(port, '127.0.0.1', () => {
    console.log(`ConflictForge listening on http://127.0.0.1:${port}`);
  });
}

module.exports = { createApp };
