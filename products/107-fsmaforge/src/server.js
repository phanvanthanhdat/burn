'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const { AtomicStore } = require('./store');
const { createSeedState } = require('./seed');
const { SseHub } = require('./sse-hub');
const {
  assertNoPrototypePollution,
  randomId,
  hashSecretPin,
  verifySecretPin,
  rotateSigningKey,
  getJwksDocument,
  signPortalToken,
  verifyPortalToken,
  appendAudit,
  verifyAuditChain,
  authenticateActor,
  hasPermission,
  canAccessRegion,
} = require('./security');
const {
  FTL_CATEGORIES,
  BIG_9_ALLERGENS,
  validateGtin14,
  validateSscc18,
  validateGln13,
  validateFdaFfrn,
  validateDunsNumber,
  validateTlc,
  classifyFoodProduct,
  traceLotGenealogy,
  scanLabelForUndeclaredAllergens,
  evaluateHaccpCcp,
  computeRecallExposure,
  scanFoodTextForPii,
} = require('./fsma-engine');
const {
  storeVaultDocument,
  sanitizeVaultMeta,
  decryptVaultDocument,
  rotateVaultKek,
  setVaultLegalHold,
  shredVaultDocument,
} = require('./vault-engine');
const {
  makeError,
  registerFoodProduct,
  updateControlStatus,
  recordCteEvent,
  recordHaccpCcpCheck,
  dispositionCcpDeviation,
  registerFsvpSupplier,
  approveFsvpSupplier,
  createRecallIncident,
  closeRecallIncident,
  recordMockRecallDrill,
  certifyMockRecallDrill,
  createWaiver,
  approveWaiver,
  evaluateProductReleaseGate,
  certifyTraceabilityPlan,
  certifyLotRelease,
  compileFdaSortableSpreadsheet,
  compileEu178Dossier,
  runPostureRadar,
} = require('./compliance-engine');
const {
  exportFdaSortableCsv,
  exportProductsCsv,
  exportCcpDeviationsCsv,
  exportRecallsCsv,
  exportTraceabilityDossierHtml,
} = require('./exporters');
const {
  createWebhook,
  rotateWebhookSecret,
  emitWebhookEvent,
  replayDelivery,
} = require('./webhook-engine');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

const STRICT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

function setSecurityHeaders(res, contentType) {
  res.setHeader('Content-Security-Policy', STRICT_CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  if (contentType) res.setHeader('Content-Type', contentType);
}

function sendJson(res, status, data) {
  setSecurityHeaders(res, 'application/json; charset=utf-8');
  res.writeHead(status);
  res.end(JSON.stringify(data));
}

function sendText(res, status, contentType, body, extraHeaders = {}) {
  setSecurityHeaders(res, contentType);
  for (const [k, v] of Object.entries(extraHeaders)) {
    res.setHeader(k, v);
  }
  res.writeHead(status);
  res.end(body);
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(makeError(413, 'PAYLOAD_TOO_LARGE', 'Request body exceeds 1MB limit'));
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
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(err);
        reject(makeError(400, 'INVALID_JSON', 'Request body must be valid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function createServer(options = {}) {
  const dataPath =
    options.dataPath ||
    process.env.FSMAFORGE_DATA_PATH ||
    path.join(__dirname, '..', 'data', 'fsmaforge-state.json');
  const webhookOptions = {
    allowLoopback: Boolean(options.allowLoopbackWebhooks || process.env.FSMAFORGE_ALLOW_LOOPBACK_WEBHOOKS === '1'),
  };

  const store = new AtomicStore(dataPath, createSeedState);
  const sseHub = new SseHub();

  function requireAuth(req, permission) {
    const apiKey =
      req.headers['x-api-key'] ||
      (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
        ? req.headers.authorization.slice(7).trim()
        : null) ||
      new URL(req.url, 'http://localhost').searchParams.get('apiKey');
    const actor = authenticateActor(store.getState(), apiKey);
    if (!actor) {
      throw makeError(401, 'UNAUTHORIZED', 'Valid X-API-Key header required');
    }
    if (permission && !hasPermission(actor, permission)) {
      throw makeError(403, 'FORBIDDEN', `Role "${actor.role}" lacks required permission "${permission}"`);
    }
    return actor;
  }

  function requirePortalAuth(req) {
    const token =
      req.headers['x-portal-token'] ||
      (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
        ? req.headers.authorization.slice(7).trim()
        : null);
    const check = verifyPortalToken(store.getState(), token);
    if (!check.valid) {
      throw makeError(401, 'PORTAL_UNAUTHORIZED', `External portal token invalid: ${check.reason}`);
    }
    return check;
  }

  function serveStatic(res, fileName) {
    const safeName = path.basename(fileName);
    const fullPath = path.join(PUBLIC_DIR, safeName);
    if (!fs.existsSync(fullPath)) {
      sendJson(res, 404, { error: 'NOT_FOUND', message: 'Static asset not found' });
      return;
    }
    const ext = path.extname(safeName).toLowerCase();
    const content = fs.readFileSync(fullPath);
    setSecurityHeaders(res, MIME_TYPES[ext] || 'application/octet-stream');
    res.writeHead(200);
    res.end(content);
  }

  function buildOverview(state, actor) {
    const products = (state.products || []).filter((p) => canAccessRegion(actor, p.region));
    const gates = products.map((p) => evaluateProductReleaseGate(state, p.id, actor));
    const cteEvents = (state.cteEvents || []).filter((e) => canAccessRegion(actor, e.region));
    const ccpChecks = (state.ccpChecks || []).filter((c) => canAccessRegion(actor, c.region));
    const fsvpSuppliers = (state.fsvpSuppliers || []).filter((s) => canAccessRegion(actor, s.region));
    const recalls = (state.recalls || []).filter((r) => canAccessRegion(actor, r.region));
    const mockDrills = (state.mockDrills || []).filter((d) => canAccessRegion(actor, d.region));
    const vaultRecords = ((state.vault && state.vault.records) || []).filter((r) =>
      canAccessRegion(actor, r.region)
    );

    const uniqueTlcs = [...new Set(cteEvents.map((e) => e.tlc).filter(Boolean))];
    const totalExposureCents = gates.reduce(
      (acc, g) => acc + BigInt(g.exposure.totalExposureCents || '0'),
      0n
    );
    const dollars = totalExposureCents / 100n;
    const rem = totalExposureCents % 100n;
    const totalExposureUsd = `$${dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',')}.${rem.toString().padStart(2, '0')}`;

    return {
      actor: {
        id: actor.id,
        name: actor.name,
        role: actor.role,
        regionScope: actor.regionScope,
      },
      summary: {
        productsTotal: products.length,
        productsPassing: gates.filter((g) => g.decision === 'PASS').length,
        productsBlocked: gates.filter((g) => g.decision !== 'PASS').length,
        cteEventsTotal: cteEvents.length,
        uniqueTlcsCount: uniqueTlcs.length,
        openCcpDeviations: ccpChecks.filter((c) => c.status === 'QUARANTINED_OPEN').length,
        fsvpVerified: fsvpSuppliers.filter((s) => s.status === 'VERIFIED_APPROVED').length,
        fsvpPending: fsvpSuppliers.filter((s) => s.status !== 'VERIFIED_APPROVED').length,
        openRecalls: recalls.filter((r) => r.status !== 'CLOSED').length,
        certifiedDrills: mockDrills.filter((d) => d.status === 'CERTIFIED_PASS').length,
        vaultRecordsActive: vaultRecords.filter((r) => !r.shredded).length,
        totalExposureUsd,
      },
      regionFreezes: state.regionFreezes || {},
      auditChain: verifyAuditChain(state.auditLog || []),
      gates,
      lastRadarRunAt: state.lastRadarRunAt || null,
    };
  }

  const server = http.createServer(async (req, res) => {
    const parsedUrl = new URL(req.url, 'http://localhost');
    const pathname = parsedUrl.pathname;
    const method = req.method.toUpperCase();

    try {
      // Static UI & Assets
      if (method === 'GET' && pathname === '/') return serveStatic(res, 'index.html');
      if (method === 'GET' && pathname === '/portal') return serveStatic(res, 'portal.html');
      if (method === 'GET' && ['/styles.css', '/app.js', '/portal.js', '/widget.js'].includes(pathname)) {
        return serveStatic(res, pathname.slice(1));
      }

      // Public Health, JWKS & Non-Sensitive Widget Posture
      if (method === 'GET' && pathname === '/api/health') {
        const state = store.getState();
        return sendJson(res, 200, {
          ok: true,
          product: 'FSMAForge',
          version: '1.0.0',
          standards: state.meta.standards,
          auditChainValid: verifyAuditChain(state.auditLog || []).valid,
          ts: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwksDocument(store.getState()));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const state = store.getState();
        const products = state.products || [];
        const gates = products.map((p) => evaluateProductReleaseGate(state, p.id, null));
        const passing = gates.filter((g) => g.decision === 'PASS').length;
        return sendJson(res, 200, {
          product: 'FSMAForge',
          standard: 'FDA FSMA §204 & EU Reg. 178/2002',
          facilitiesTotal: products.length,
          facilitiesPassing: passing,
          readinessPct:
            gates.length > 0
              ? Math.round(gates.reduce((a, g) => a + g.readinessPct, 0) / gates.length)
              : 100,
          fda24hSortableReady: passing === products.length && products.length > 0,
          updatedAt: new Date().toISOString(),
        });
      }

      // SSE Live Stream
      if (method === 'GET' && pathname === '/api/stream') {
        const actor = requireAuth(req, 'overview:read');
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive',
          'X-Content-Type-Options': 'nosniff',
        });
        sseHub.addClient(res, actor);
        return;
      }

      // Overview & Reference Catalog
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, 'overview:read');
        return sendJson(res, 200, buildOverview(store.getState(), actor));
      }

      if (method === 'GET' && pathname === '/api/reference/ftl') {
        requireAuth(req, 'overview:read');
        return sendJson(res, 200, {
          ftlCategories: FTL_CATEGORIES,
          big9Allergens: BIG_9_ALLERGENS,
        });
      }

      // Pure Utility Endpoints (Validators, Classifier, Allergen Scanner, Exposure)
      if (method === 'POST' && pathname === '/api/tools/validate-ids') {
        requireAuth(req, 'overview:read');
        const body = await readJsonBody(req);
        const result = {};
        if (body.gtin14 !== undefined) result.gtin14 = validateGtin14(body.gtin14);
        if (body.sscc18 !== undefined) result.sscc18 = validateSscc18(body.sscc18);
        if (body.gln13 !== undefined) result.gln13 = validateGln13(body.gln13);
        if (body.fdaFfrn !== undefined) result.fdaFfrn = validateFdaFfrn(body.fdaFfrn);
        if (body.dunsNumber !== undefined) result.dunsNumber = validateDunsNumber(body.dunsNumber);
        if (body.tlc !== undefined) result.tlc = validateTlc(body.tlc);
        return sendJson(res, 200, { valid: Object.values(result).every((v) => v.valid), results: result });
      }

      if (method === 'POST' && pathname === '/api/tools/classify-ftl') {
        requireAuth(req, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, classifyFoodProduct(body));
      }

      if (method === 'POST' && pathname === '/api/tools/scan-allergens') {
        requireAuth(req, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(
          res,
          200,
          scanLabelForUndeclaredAllergens(body.ingredientStatement, body.declaredAllergens)
        );
      }

      if (method === 'POST' && pathname === '/api/tools/evaluate-ccp') {
        requireAuth(req, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, evaluateHaccpCcp(body));
      }

      if (method === 'POST' && pathname === '/api/tools/exposure') {
        requireAuth(req, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, computeRecallExposure(body));
      }

      // Products / Facilities & Release Gates
      if (method === 'GET' && pathname === '/api/products') {
        const actor = requireAuth(req, 'products:read');
        const state = store.getState();
        const products = (state.products || [])
          .filter((p) => canAccessRegion(actor, p.region))
          .map((p) => ({
            ...p,
            gate: evaluateProductReleaseGate(state, p.id, actor),
          }));
        return sendJson(res, 200, { products });
      }

      if (method === 'POST' && pathname === '/api/products') {
        const actor = requireAuth(req, 'products:write');
        const body = await readJsonBody(req);
        const product = store.mutate((state) => {
          const p = registerFoodProduct(state, body, actor);
          appendAudit(state, {
            action: 'PRODUCT_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: p.region,
            resourceType: 'product',
            resourceId: p.id,
            summary: `Registered FTL food product "${p.name}" (${p.classification.ftlCategory})`,
          });
          return p;
        });
        sseHub.broadcast('product.registered', { productId: product.id, name: product.name }, product.region);
        await emitWebhookEvent(store.getState(), 'product.registered', { productId: product.id, sku: product.sku }, webhookOptions);
        store.save();
        return sendJson(res, 201, { product });
      }

      const gateMatch = pathname.match(/^\/api\/products\/([^/]+)\/release-gate$/);
      if (method === 'GET' && gateMatch) {
        const actor = requireAuth(req, 'products:read');
        const gate = evaluateProductReleaseGate(store.getState(), decodeURIComponent(gateMatch[1]), actor);
        return sendJson(res, 200, gate);
      }

      const certifyPlanMatch = pathname.match(/^\/api\/products\/([^/]+)\/certify$/);
      if (method === 'POST' && certifyPlanMatch) {
        const actor = requireAuth(req, 'plan:certify');
        const body = await readJsonBody(req);
        const productId = decodeURIComponent(certifyPlanMatch[1]);
        const result = store.mutate((state) => {
          const out = certifyTraceabilityPlan(state, productId, body, actor);
          appendAudit(state, {
            action: 'TRACEABILITY_PLAN_CERTIFIED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: out.product.region,
            resourceType: 'product',
            resourceId: out.product.id,
            summary: `Certified FSMA 204 Traceability Plan for "${out.product.name}" (FSTP1)`,
          });
          return out;
        });
        sseHub.broadcast('plan.certified', { productId: result.product.id }, result.product.region);
        await emitWebhookEvent(store.getState(), 'plan.certified', { productId: result.product.id, kid: result.cert.kid }, webhookOptions);
        store.save();
        return sendJson(res, 200, result);
      }

      const euDossierMatch = pathname.match(/^\/api\/products\/([^/]+)\/eu-178$/);
      if (method === 'GET' && euDossierMatch) {
        const actor = requireAuth(req, 'exports:read');
        const dossier = compileEu178Dossier(store.getState(), decodeURIComponent(euDossierMatch[1]), actor);
        return sendJson(res, 200, dossier);
      }

      const htmlDossierMatch = pathname.match(/^\/api\/products\/([^/]+)\/dossier\.html$/);
      if (method === 'GET' && htmlDossierMatch) {
        const actor = requireAuth(req, 'exports:read');
        const html = exportTraceabilityDossierHtml(store.getState(), decodeURIComponent(htmlDossierMatch[1]), actor);
        return sendText(res, 200, 'text/html; charset=utf-8', html);
      }

      // Controls Matrix
      if (method === 'GET' && pathname === '/api/controls') {
        const actor = requireAuth(req, 'controls:read');
        const productId = parsedUrl.searchParams.get('productId');
        const controls = (store.getState().controls || []).filter(
          (c) => canAccessRegion(actor, c.region) && (!productId || c.productId === productId)
        );
        return sendJson(res, 200, { controls });
      }

      const ctrlMatch = pathname.match(/^\/api\/controls\/([^/]+)$/);
      if (method === 'PATCH' && ctrlMatch) {
        const actor = requireAuth(req, 'controls:write');
        const body = await readJsonBody(req);
        const control = store.mutate((state) => {
          const c = updateControlStatus(state, decodeURIComponent(ctrlMatch[1]), body, actor);
          appendAudit(state, {
            action: 'CONTROL_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: c.region,
            resourceType: 'control',
            resourceId: c.id,
            summary: `Updated control ${c.code} to ${c.status}`,
          });
          return c;
        });
        sseHub.broadcast('control.updated', { controlId: control.id, status: control.status }, control.region);
        return sendJson(res, 200, { control });
      }

      // CTE / KDE Events & Bidirectional Lot Genealogy
      if (method === 'GET' && pathname === '/api/cte-events') {
        const actor = requireAuth(req, 'cte:read');
        const productId = parsedUrl.searchParams.get('productId');
        const tlc = parsedUrl.searchParams.get('tlc');
        const events = (store.getState().cteEvents || []).filter(
          (e) =>
            canAccessRegion(actor, e.region) &&
            (!productId || e.productId === productId) &&
            (!tlc || e.tlc === tlc.toUpperCase())
        );
        return sendJson(res, 200, { events });
      }

      if (method === 'POST' && pathname === '/api/cte-events') {
        const actor = requireAuth(req, 'cte:write');
        const body = await readJsonBody(req);
        const event = store.mutate((state) => {
          const ev = recordCteEvent(state, body, actor);
          appendAudit(state, {
            action: 'CTE_EVENT_RECORDED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: ev.region,
            resourceType: 'cte_event',
            resourceId: ev.id,
            summary: `Recorded ${ev.cteType} CTE for TLC ${ev.tlc || 'PRE-LOT'} (${ev.quantity} ${ev.unit})`,
          });
          return ev;
        });
        sseHub.broadcast('cte.recorded', { eventId: event.id, cteType: event.cteType, tlc: event.tlc }, event.region);
        await emitWebhookEvent(store.getState(), 'cte.recorded', { eventId: event.id, cteType: event.cteType, tlc: event.tlc }, webhookOptions);
        store.save();
        return sendJson(res, 201, { event });
      }

      const traceMatch = pathname.match(/^\/api\/lots\/([^/]+)\/trace$/);
      if (method === 'GET' && traceMatch) {
        const actor = requireAuth(req, 'cte:read');
        const tlc = decodeURIComponent(traceMatch[1]).toUpperCase();
        const visibleEvents = (store.getState().cteEvents || []).filter((e) => canAccessRegion(actor, e.region));
        const genealogy = traceLotGenealogy(visibleEvents, tlc);
        return sendJson(res, 200, genealogy);
      }

      const certifyLotMatch = pathname.match(/^\/api\/lots\/([^/]+)\/certify$/);
      if (method === 'POST' && certifyLotMatch) {
        const actor = requireAuth(req, 'lots:certify');
        const body = await readJsonBody(req);
        const tlc = decodeURIComponent(certifyLotMatch[1]);
        const result = store.mutate((state) => {
          const out = certifyLotRelease(state, tlc, body, actor);
          const prod = state.products.find((p) => p.id === out.productId);
          appendAudit(state, {
            action: 'LOT_RELEASE_CERTIFIED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: prod ? prod.region : 'ALL',
            resourceType: 'lot',
            resourceId: out.tlc,
            summary: `Certified lot "${out.tlc}" for commercial release (FSLT1)`,
          });
          return out;
        });
        sseHub.broadcast('lot.certified', { tlc: result.tlc }, 'ALL');
        await emitWebhookEvent(store.getState(), 'lot.certified', { tlc: result.tlc, kid: result.cert.kid }, webhookOptions);
        store.save();
        return sendJson(res, 200, result);
      }

      // FDA 24-Hour Electronic Sortable Spreadsheet JSON & CSV
      if (method === 'GET' && pathname === '/api/fda-sortable') {
        const actor = requireAuth(req, 'exports:read');
        const compiled = compileFdaSortableSpreadsheet(
          store.getState(),
          {
            productId: parsedUrl.searchParams.get('productId') || undefined,
            tlc: parsedUrl.searchParams.get('tlc') || undefined,
          },
          actor
        );
        return sendJson(res, 200, compiled);
      }

      // HACCP CCP Checks & Dispositions
      if (method === 'GET' && pathname === '/api/ccp-checks') {
        const actor = requireAuth(req, 'ccp:read');
        const productId = parsedUrl.searchParams.get('productId');
        const checks = (store.getState().ccpChecks || []).filter(
          (c) => canAccessRegion(actor, c.region) && (!productId || c.productId === productId)
        );
        return sendJson(res, 200, { checks });
      }

      if (method === 'POST' && pathname === '/api/ccp-checks') {
        const actor = requireAuth(req, 'ccp:write');
        const body = await readJsonBody(req);
        const check = store.mutate((state) => {
          const c = recordHaccpCcpCheck(state, body, actor);
          appendAudit(state, {
            action: 'HACCP_CCP_RECORDED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: c.region,
            resourceType: 'ccp',
            resourceId: c.id,
            summary: `Recorded HACCP ${c.ccpCode} (${c.ccpType}) — ${c.status}`,
          });
          return c;
        });
        sseHub.broadcast('ccp.recorded', { ccpId: check.id, status: check.status }, check.region);
        await emitWebhookEvent(store.getState(), 'ccp.recorded', { ccpId: check.id, status: check.status, tlc: check.tlc }, webhookOptions);
        store.save();
        return sendJson(res, 201, { check });
      }

      const ccpDispMatch = pathname.match(/^\/api\/ccp-checks\/([^/]+)\/disposition$/);
      if (method === 'POST' && ccpDispMatch) {
        const actor = requireAuth(req, 'ccp:disposition');
        const body = await readJsonBody(req);
        const ccp = store.mutate((state) => {
          const c = dispositionCcpDeviation(state, decodeURIComponent(ccpDispMatch[1]), body, actor);
          appendAudit(state, {
            action: 'HACCP_CCP_DISPOSITIONED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: c.region,
            resourceType: 'ccp',
            resourceId: c.id,
            summary: `Dispositioned HACCP CCP ${c.ccpCode} via ${c.dispositionAction} (FSCP1)`,
          });
          return c;
        });
        sseHub.broadcast('ccp.dispositioned', { ccpId: ccp.id, action: ccp.dispositionAction }, ccp.region);
        return sendJson(res, 200, { check: ccp, cert: ccp.cert });
      }

      // FSVP Foreign Suppliers
      if (method === 'GET' && pathname === '/api/fsvp-suppliers') {
        const actor = requireAuth(req, 'fsvp:read');
        const suppliers = (store.getState().fsvpSuppliers || []).filter((s) => canAccessRegion(actor, s.region));
        return sendJson(res, 200, { suppliers });
      }

      if (method === 'POST' && pathname === '/api/fsvp-suppliers') {
        const actor = requireAuth(req, 'fsvp:write');
        const body = await readJsonBody(req);
        const supplier = store.mutate((state) => {
          const s = registerFsvpSupplier(state, body, actor);
          appendAudit(state, {
            action: 'FSVP_SUPPLIER_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: s.region,
            resourceType: 'fsvp_supplier',
            resourceId: s.id,
            summary: `Registered FSVP supplier "${s.supplierName}" (DUNS ${s.dunsNumber})`,
          });
          return s;
        });
        return sendJson(res, 201, { supplier });
      }

      const fsvpApproveMatch = pathname.match(/^\/api\/fsvp-suppliers\/([^/]+)\/approve$/);
      if (method === 'POST' && fsvpApproveMatch) {
        const actor = requireAuth(req, 'fsvp:approve');
        const body = await readJsonBody(req);
        const supplier = store.mutate((state) => {
          const s = approveFsvpSupplier(state, decodeURIComponent(fsvpApproveMatch[1]), body, actor);
          appendAudit(state, {
            action: 'FSVP_SUPPLIER_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: s.region,
            resourceType: 'fsvp_supplier',
            resourceId: s.id,
            summary: `Approved FSVP foreign supplier "${s.supplierName}" (FSFV1)`,
          });
          return s;
        });
        return sendJson(res, 200, { supplier, cert: supplier.cert });
      }

      // Recalls & 24h RFR / RASFF Clocks
      if (method === 'GET' && pathname === '/api/recalls') {
        const actor = requireAuth(req, 'recalls:read');
        const recalls = (store.getState().recalls || []).filter((r) => canAccessRegion(actor, r.region));
        return sendJson(res, 200, { recalls });
      }

      if (method === 'POST' && pathname === '/api/recalls') {
        const actor = requireAuth(req, 'recalls:write');
        const body = await readJsonBody(req);
        const recall = store.mutate((state) => {
          const r = createRecallIncident(state, body, actor);
          appendAudit(state, {
            action: 'RECALL_INITIATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: r.region,
            resourceType: 'recall',
            resourceId: r.id,
            summary: `Initiated ${r.recallClass} recall for TLC ${r.affectedTlc || 'N/A'}`,
          });
          return r;
        });
        sseHub.broadcast('recall.initiated', { recallId: recall.id, recallClass: recall.recallClass }, recall.region);
        await emitWebhookEvent(store.getState(), 'recall.initiated', { recallId: recall.id, recallClass: recall.recallClass, affectedTlc: recall.affectedTlc }, webhookOptions);
        store.save();
        return sendJson(res, 201, { recall });
      }

      const recallCloseMatch = pathname.match(/^\/api\/recalls\/([^/]+)\/close$/);
      if (method === 'POST' && recallCloseMatch) {
        const actor = requireAuth(req, 'recalls:close');
        const body = await readJsonBody(req);
        const recall = store.mutate((state) => {
          const r = closeRecallIncident(state, decodeURIComponent(recallCloseMatch[1]), body, actor);
          appendAudit(state, {
            action: 'RECALL_CLOSED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: r.region,
            resourceType: 'recall',
            resourceId: r.id,
            summary: `Closed recall ${r.id} with ${r.effectivenessPct}% reconciliation (FSRC1)`,
          });
          return r;
        });
        sseHub.broadcast('recall.closed', { recallId: recall.id }, recall.region);
        return sendJson(res, 200, { recall, cert: recall.cert });
      }

      // 24-Hour Mock Recall Drills
      if (method === 'GET' && pathname === '/api/mock-drills') {
        const actor = requireAuth(req, 'drills:read');
        const drills = (store.getState().mockDrills || []).filter((d) => canAccessRegion(actor, d.region));
        return sendJson(res, 200, { drills });
      }

      if (method === 'POST' && pathname === '/api/mock-drills') {
        const actor = requireAuth(req, 'drills:write');
        const body = await readJsonBody(req);
        const drill = store.mutate((state) => {
          const d = recordMockRecallDrill(state, body, actor);
          appendAudit(state, {
            action: 'MOCK_RECALL_DRILL_LOGGED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: d.region,
            resourceType: 'mock_drill',
            resourceId: d.id,
            summary: `Logged 24h mock recall drill on TLC ${d.targetTlc} (${d.elapsedMinutes}m, ${d.massBalanceRecoveryPct}%)`,
          });
          return d;
        });
        return sendJson(res, 201, { drill });
      }

      const drillCertMatch = pathname.match(/^\/api\/mock-drills\/([^/]+)\/certify$/);
      if (method === 'POST' && drillCertMatch) {
        const actor = requireAuth(req, 'drills:certify');
        const body = await readJsonBody(req);
        const drill = store.mutate((state) => {
          const d = certifyMockRecallDrill(state, decodeURIComponent(drillCertMatch[1]), body, actor);
          appendAudit(state, {
            action: 'MOCK_RECALL_DRILL_CERTIFIED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: d.region,
            resourceType: 'mock_drill',
            resourceId: d.id,
            summary: `Certified mock recall drill ${d.id} (FSMR1)`,
          });
          return d;
        });
        return sendJson(res, 200, { drill, cert: drill.cert });
      }

      // Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:read');
        const waivers = (store.getState().waivers || []).filter((w) => canAccessRegion(actor, w.region));
        return sendJson(res, 200, { waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:write');
        const body = await readJsonBody(req);
        const waiver = store.mutate((state) => {
          const w = createWaiver(state, body, actor);
          appendAudit(state, {
            action: 'WAIVER_REQUESTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: w.region,
            resourceType: 'waiver',
            resourceId: w.id,
            summary: `Requested time-bound waiver for ${w.controlCode}`,
          });
          return w;
        });
        return sendJson(res, 201, { waiver });
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        const actor = requireAuth(req, 'waivers:approve');
        const body = await readJsonBody(req);
        const waiver = store.mutate((state) => {
          const w = approveWaiver(state, decodeURIComponent(waiverApproveMatch[1]), body, actor);
          appendAudit(state, {
            action: 'WAIVER_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: w.region,
            resourceType: 'waiver',
            resourceId: w.id,
            summary: `Approved waiver ${w.id} for ${w.controlCode} (FSWA1)`,
          });
          return w;
        });
        return sendJson(res, 200, { waiver, cert: waiver.cert });
      }

      // Governance: Region Inspection Freeze, Posture Radar, Signing Key Rotation
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, 'governance:freeze');
        const body = await readJsonBody(req);
        const region = String(body.region || 'US_FDA').toUpperCase();
        const active = Boolean(body.active);
        const freeze = store.mutate((state) => {
          if (!state.regionFreezes) state.regionFreezes = {};
          state.regionFreezes[region] = {
            active,
            reason: active ? String(body.reason || 'FDA Form 482 / EU Food Safety Inspection Freeze').trim() : null,
            updatedBy: actor.id,
            updatedAt: new Date().toISOString(),
          };
          appendAudit(state, {
            action: active ? 'REGION_FREEZE_ENABLED' : 'REGION_FREEZE_RELEASED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: region,
            resourceType: 'governance',
            resourceId: region,
            summary: `${active ? 'Enabled' : 'Released'} inspection freeze for region ${region}`,
          });
          return state.regionFreezes[region];
        });
        sseHub.broadcast('governance.freeze', { region, active }, region);
        return sendJson(res, 200, { region, freeze });
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, 'radar:run');
        const body = await readJsonBody(req);
        const force = Boolean(body.force) && actor.role === 'ADMIN';
        const snapshot = store.mutate((state) => {
          const s = runPostureRadar(state, actor, { force });
          appendAudit(state, {
            action: 'POSTURE_RADAR_EXECUTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: actor.regionScope,
            resourceType: 'radar',
            resourceId: s.id,
            summary: `Posture radar scanned ${s.productsScanned} products (${s.passingProducts} PASS, ${s.blockedProducts} BLOCKED)`,
          });
          return s;
        });
        sseHub.broadcast('radar.completed', { id: snapshot.id, alertCount: snapshot.alerts.length }, 'ALL');
        return sendJson(res, 200, snapshot);
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, 'keys:rotate');
        const nextKey = store.mutate((state) => {
          const k = rotateSigningKey(state, actor);
          appendAudit(state, {
            action: 'SIGNING_KEY_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'jwks',
            resourceId: k.kid,
            summary: `Rotated Ed25519 signing key to ${k.kid} (dual-key JWKS window active)`,
          });
          return k;
        });
        return sendJson(res, 200, { kid: nextKey.kid, jwks: getJwksDocument(store.getState()) });
      }

      // 2-Year / 3-Year AES-256-GCM Food Safety Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:read');
        const state = store.getState();
        const records = ((state.vault && state.vault.records) || [])
          .filter((r) => canAccessRegion(actor, r.region))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, {
          activeKekId: state.vault ? state.vault.activeKekId : null,
          records,
        });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:write');
        const body = await readJsonBody(req);
        const region = String(body.region || 'US_FDA').toUpperCase();
        if (!canAccessRegion(actor, region)) {
          throw makeError(403, 'REGION_SCOPE_DENIED', `Actor cannot store vault records in region "${region}"`);
        }
        const record = store.mutate((state) => {
          const rec = storeVaultDocument(state, { ...body, region }, actor);
          appendAudit(state, {
            action: 'VAULT_RECORD_STORED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: rec.region,
            resourceType: 'vault',
            resourceId: rec.id,
            summary: `Encrypted "${rec.title}" (${rec.retentionMonths}m retention)`,
          });
          return rec;
        });
        return sendJson(res, 201, { record });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, 'vault:rotate');
        const resRot = store.mutate((state) => {
          const out = rotateVaultKek(state, actor);
          appendAudit(state, {
            action: 'VAULT_KEK_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'vault',
            resourceId: out.newKekId,
            summary: `Rotated vault KEK (${out.rewrapped} DEKs re-wrapped)`,
          });
          return out;
        });
        return sendJson(res, 200, resRot);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'GET' && vaultDecryptMatch) {
        const actor = requireAuth(req, 'vault:decrypt');
        const recId = decodeURIComponent(vaultDecryptMatch[1]);
        const state = store.getState();
        const raw = ((state.vault && state.vault.records) || []).find((r) => r.id === recId);
        if (raw && !canAccessRegion(actor, raw.region)) {
          throw makeError(403, 'REGION_SCOPE_DENIED', `Actor cannot decrypt records in region "${raw.region}"`);
        }
        const doc = decryptVaultDocument(state, recId);
        return sendJson(res, 200, { document: doc });
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, 'vault:hold');
        const body = await readJsonBody(req);
        const rec = store.mutate((state) => {
          const r = setVaultLegalHold(state, decodeURIComponent(vaultHoldMatch[1]), body.hold, body.reason);
          appendAudit(state, {
            action: r.legalHold ? 'VAULT_LEGAL_HOLD_SET' : 'VAULT_LEGAL_HOLD_CLEARED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: r.region,
            resourceType: 'vault',
            resourceId: r.id,
            summary: `${r.legalHold ? 'Placed' : 'Cleared'} legal hold on vault record ${r.id}`,
          });
          return r;
        });
        return sendJson(res, 200, { record: rec });
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, 'vault:shred');
        const body = await readJsonBody(req);
        const rec = store.mutate((state) => {
          const r = shredVaultDocument(state, decodeURIComponent(vaultShredMatch[1]), {
            overrideExpiredCheck: Boolean(body.overrideExpiredCheck) && actor.role === 'ADMIN',
          });
          appendAudit(state, {
            action: 'VAULT_RECORD_SHREDDED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: r.region,
            resourceType: 'vault',
            resourceId: r.id,
            summary: `Cryptographically shredded vault record ${r.id}`,
          });
          return r;
        });
        return sendJson(res, 200, { record: rec });
      }

      // Raw UTF-8 BOM Formula-Safe CSV Exports
      if (method === 'GET' && pathname === '/api/exports/fda-sortable.csv') {
        const actor = requireAuth(req, 'exports:read');
        const csv = exportFdaSortableCsv(
          store.getState(),
          {
            productId: parsedUrl.searchParams.get('productId') || undefined,
            tlc: parsedUrl.searchParams.get('tlc') || undefined,
          },
          actor
        );
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="fsma204-fda-sortable-spreadsheet.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/products.csv') {
        const actor = requireAuth(req, 'exports:read');
        return sendText(res, 200, 'text/csv; charset=utf-8', exportProductsCsv(store.getState(), actor), {
          'Content-Disposition': 'attachment; filename="fsmaforge-products.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/ccp-deviations.csv') {
        const actor = requireAuth(req, 'exports:read');
        return sendText(res, 200, 'text/csv; charset=utf-8', exportCcpDeviationsCsv(store.getState(), actor), {
          'Content-Disposition': 'attachment; filename="fsmaforge-ccp-deviations.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/recalls.csv') {
        const actor = requireAuth(req, 'exports:read');
        return sendText(res, 200, 'text/csv; charset=utf-8', exportRecallsCsv(store.getState(), actor), {
          'Content-Disposition': 'attachment; filename="fsmaforge-recalls.csv"',
        });
      }

      // External FDA Investigator / Supply-Chain Partner Portal — Admin Endpoints
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requireAuth(req, 'portal:admin');
        const state = store.getState();
        const invites = (state.portalInvites || []).map((i) => ({
          id: i.id,
          partnerName: i.partnerName,
          partnerType: i.partnerType,
          region: i.region,
          productIds: i.productIds,
          status: i.status,
          expiresAt: i.expiresAt,
          createdAt: i.createdAt,
        }));
        return sendJson(res, 200, { invites, inquiries: state.portalInquiries || [] });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        const pin = String(body.pin || '').trim();
        if (pin.length < 6) {
          throw makeError(400, 'WEAK_PORTAL_PIN', 'External FDA/Partner portal PIN must be at least 6 characters');
        }
        const invite = store.mutate((state) => {
          const inv = {
            id: randomId('inv'),
            partnerName: String(body.partnerName || 'FDA Investigator / Supply-Chain Partner').trim(),
            partnerType: String(body.partnerType || 'FDA_INVESTIGATOR').trim().toUpperCase(),
            region: String(body.region || 'US_FDA').trim().toUpperCase(),
            productIds: Array.isArray(body.productIds) ? body.productIds : [],
            pinHash: hashSecretPin(pin),
            status: 'ACTIVE',
            expiresAt: body.expiresAt || new Date(Date.now() + 14 * 24 * 3600 * 1000).toISOString(),
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          if (!Array.isArray(state.portalInvites)) state.portalInvites = [];
          state.portalInvites.unshift(inv);
          appendAudit(state, {
            action: 'PORTAL_INVITE_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: inv.region,
            resourceType: 'portal_invite',
            resourceId: inv.id,
            summary: `Created PIN-gated portal invite for "${inv.partnerName}"`,
          });
          return inv;
        });
        return sendJson(res, 201, {
          invite: {
            id: invite.id,
            partnerName: invite.partnerName,
            partnerType: invite.partnerType,
            region: invite.region,
            productIds: invite.productIds,
            status: invite.status,
            expiresAt: invite.expiresAt,
          },
        });
      }

      const revokeInvMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokeInvMatch) {
        const actor = requireAuth(req, 'portal:admin');
        const invId = decodeURIComponent(revokeInvMatch[1]);
        store.mutate((state) => {
          const inv = (state.portalInvites || []).find((i) => i.id === invId);
          if (!inv) throw makeError(404, 'INVITE_NOT_FOUND', `Invite "${invId}" not found`);
          inv.status = 'REVOKED';
          inv.revokedAt = new Date().toISOString();
          appendAudit(state, {
            action: 'PORTAL_INVITE_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: inv.region,
            resourceType: 'portal_invite',
            resourceId: inv.id,
            summary: `Revoked portal invite ${inv.id}`,
          });
        });
        return sendJson(res, 200, { ok: true, inviteId: invId, status: 'REVOKED' });
      }

      if (method === 'POST' && pathname === '/api/portal/tokens/revoke') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        if (!body.jti) throw makeError(400, 'JTI_REQUIRED', 'jti is required for instant token revocation');
        store.mutate((state) => {
          if (!Array.isArray(state.revokedJtis)) state.revokedJtis = [];
          if (!state.revokedJtis.includes(body.jti)) state.revokedJtis.push(body.jti);
          appendAudit(state, {
            action: 'PORTAL_TOKEN_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'portal_token',
            resourceId: body.jti,
            summary: `Instantly revoked portal token JTI ${body.jti}`,
          });
        });
        return sendJson(res, 200, { ok: true, revokedJti: body.jti });
      }

      // External Portal — Public PIN Login & Scoped Zero-Leakage Views
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const state = store.getState();
        const invite = (state.portalInvites || []).find((i) => i.id === body.inviteId);
        if (!invite || invite.status !== 'ACTIVE') {
          throw makeError(401, 'PORTAL_AUTH_FAILED', 'Invalid or revoked portal invite');
        }
        if (invite.expiresAt && new Date(invite.expiresAt).getTime() < Date.now()) {
          throw makeError(401, 'PORTAL_INVITE_EXPIRED', 'Portal invite has expired');
        }
        if (!verifySecretPin(body.pin, invite.pinHash)) {
          throw makeError(401, 'PORTAL_AUTH_FAILED', 'Invalid portal PIN');
        }
        const signed = signPortalToken(state, {
          inviteId: invite.id,
          partnerName: invite.partnerName,
          partnerType: invite.partnerType,
          region: invite.region,
          productIds: invite.productIds,
        });
        store.save();
        return sendJson(res, 200, {
          token: signed.token,
          jti: signed.payload.jti,
          expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
          partnerName: invite.partnerName,
          partnerType: invite.partnerType,
        });
      }

      if (method === 'GET' && pathname === '/api/portal/view') {
        const { invite } = requirePortalAuth(req);
        const state = store.getState();
        const allowedSet = new Set(invite.productIds || []);
        const scopedProducts = (state.products || [])
          .filter((p) => allowedSet.has(p.id))
          .map((p) => {
            const gate = evaluateProductReleaseGate(state, p.id, null);
            return {
              id: p.id,
              name: p.name,
              sku: p.sku,
              region: p.region,
              facilityName: p.facilityName,
              facilityGln: p.facilityGln,
              gtin14: p.gtin14,
              fdaFfrn: p.fdaFfrn,
              ftlCategory: p.classification.ftlCategory,
              fsma204Scope: p.classification.fsma204Scope,
              gateDecision: gate.decision,
              readinessPct: gate.readinessPct,
              planCertToken: p.planCert ? p.planCert.token : null,
            };
          });
        const scopedCtes = (state.cteEvents || [])
          .filter((e) => allowedSet.has(e.productId))
          .map((e) => ({
            id: e.id,
            productId: e.productId,
            cteType: e.cteType,
            tlc: e.tlc,
            eventDate: e.eventDate,
            quantity: e.quantity,
            unit: e.unit,
            locationGln: e.locationGln,
            referenceDocNumber: e.referenceDocNumber,
            sscc18: e.sscc18,
          }));
        return sendJson(res, 200, {
          partnerName: invite.partnerName,
          partnerType: invite.partnerType,
          region: invite.region,
          products: scopedProducts,
          cteEvents: scopedCtes,
          jwks: getJwksDocument(state),
        });
      }

      if (method === 'GET' && pathname === '/api/portal/fda-sortable.csv') {
        const { invite } = requirePortalAuth(req);
        const state = store.getState();
        const allowedSet = new Set(invite.productIds || []);
        const requestedProduct = parsedUrl.searchParams.get('productId');
        if (requestedProduct && !allowedSet.has(requestedProduct)) {
          throw makeError(403, 'PORTAL_SCOPE_DENIED', 'Requested product is outside portal invite scope');
        }
        const scopedState = {
          ...state,
          cteEvents: (state.cteEvents || []).filter((e) => allowedSet.has(e.productId)),
        };
        const csv = exportFdaSortableCsv(
          scopedState,
          {
            productId: requestedProduct || undefined,
            tlc: parsedUrl.searchParams.get('tlc') || undefined,
          },
          null
        );
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="fda-24h-sortable-portal.csv"',
        });
      }

      if (method === 'POST' && pathname === '/api/portal/inquiries') {
        const { invite } = requirePortalAuth(req);
        const body = await readJsonBody(req);
        const pii = scanFoodTextForPii(body.message || '');
        if (!pii.clean) {
          throw makeError(400, 'CONSUMER_PII_DETECTED', 'Consumer PII blocked in portal inquiry');
        }
        const inquiry = store.mutate((state) => {
          const inq = {
            id: randomId('inq'),
            inviteId: invite.id,
            partnerName: invite.partnerName,
            tlc: body.tlc ? String(body.tlc).trim().toUpperCase() : null,
            subject: String(body.subject || 'FDA 24h Traceability Clarification').trim(),
            message: String(body.message || '').trim(),
            createdAt: new Date().toISOString(),
          };
          if (!Array.isArray(state.portalInquiries)) state.portalInquiries = [];
          state.portalInquiries.unshift(inq);
          appendAudit(state, {
            action: 'PORTAL_INQUIRY_SUBMITTED',
            actorId: invite.id,
            actorRole: 'EXTERNAL_PORTAL',
            regionScope: invite.region,
            resourceType: 'portal_inquiry',
            resourceId: inq.id,
            summary: `External inquiry from ${invite.partnerName}: ${inq.subject}`,
          });
          return inq;
        });
        return sendJson(res, 201, { inquiry });
      }

      // Webhooks & Replay
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, 'webhooks:read');
        const state = store.getState();
        return sendJson(res, 200, {
          webhooks: state.webhooks || [],
          deliveries: state.webhookDeliveries || [],
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, 'webhooks:write');
        const body = await readJsonBody(req);
        const hook = store.mutate((state) => {
          const h = createWebhook(state, body, webhookOptions);
          appendAudit(state, {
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
        const hook = store.mutate((state) => {
          const h = rotateWebhookSecret(state, decodeURIComponent(whRotateMatch[1]));
          appendAudit(state, {
            action: 'WEBHOOK_SECRET_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook',
            resourceId: h.id,
            summary: `Rotated webhook HMAC secret with 24h dual-secret grace window`,
          });
          return h;
        });
        return sendJson(res, 200, { webhook: hook });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requireAuth(req, 'webhooks:write');
        const delivery = await replayDelivery(
          store.getState(),
          decodeURIComponent(whReplayMatch[1]),
          webhookOptions
        );
        store.save();
        return sendJson(res, 200, { delivery });
      }

      // Tamper-Evident Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, 'audit:read');
        const state = store.getState();
        const entries = (state.auditLog || []).filter((e) => canAccessRegion(actor, e.regionScope));
        return sendJson(res, 200, {
          verification: verifyAuditChain(state.auditLog || []),
          entries: entries.slice(-100).reverse(),
        });
      }

      return sendJson(res, 404, { error: 'NOT_FOUND', message: `Route ${method} ${pathname} not found` });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, {
        error: err.code || 'INTERNAL_ERROR',
        message: err.message || 'Internal server error',
        details: err.details || undefined,
      });
    }
  });

  server.store = store;
  server.sseHub = sseHub;
  server.shutdown = () =>
    new Promise((resolve) => {
      sseHub.closeAll();
      server.close(() => resolve());
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections();
      }
    });

  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3107);
  const srv = createServer();
  srv.listen(port, '127.0.0.1', () => {
    console.log(`FSMAForge running at http://127.0.0.1:${port}`);
  });
}

module.exports = { createServer, STRICT_CSP };
