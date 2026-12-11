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
  canAccessRegion,
  securityHeaders,
  getJwks,
  rotateSigningKeys,
  verifyCertificateWithJwks,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  appendAudit,
  verifyAuditChain,
} = require('./security');
const {
  validateCasNumber,
  calculateHomogeneousConcentration,
  evaluateExemptionStatus,
  lintFmdDeclaration,
} = require('./substance-engine');
const {
  registerProduct,
  registerSupplier,
  registerSubstance,
  certifySubstance,
  registerExemption,
  submitFmdDeclaration,
  certifyFmdDeclaration,
  registerLabReport,
  createCap,
  verifyCap,
  requestWaiver,
  approveWaiver,
  setRegionFreeze,
} = require('./fmd-engine');
const {
  evaluateProductCompliance,
  compileScipDossier,
  certifyScipDossier,
  computeComplianceReadiness,
  runPostureRadar,
} = require('./scip-engine');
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
  exportSubstancesCsv,
  exportDeclarationsCsv,
  exportBomComplianceCsv,
  renderEuDocAndScipPackHtml,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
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

function sendBuffer(res, status, buf, contentType, extraHeaders = {}) {
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(buf);
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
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
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        const parsed = JSON.parse(raw);
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(err);
        const parseErr = new Error('Invalid JSON payload');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

function authenticateActor(req, state) {
  const headerKey =
    req.headers['x-api-key'] ||
    (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
      ? req.headers.authorization.slice(7).trim()
      : null);
  const urlObj = new URL(req.url, 'http://localhost');
  const queryKey = urlObj.searchParams.get('apiKey');
  const candidate = headerKey || queryKey;
  if (!candidate) return null;
  return (state.apiKeys || []).find((k) => k.key === candidate) || null;
}

function requireAuth(req, res, state, permission) {
  const actor = authenticateActor(req, state);
  if (!actor) {
    sendJson(res, 401, { error: 'Valid X-Api-Key required', code: 'UNAUTHORIZED' });
    return null;
  }
  if (permission && !hasPermission(actor, permission)) {
    sendJson(res, 403, { error: `Role ${actor.role} lacks permission ${permission}`, code: 'FORBIDDEN' });
    return null;
  }
  return actor;
}

function requirePortalAuth(req, res, state) {
  const raw =
    req.headers['x-portal-token'] ||
    (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
      ? req.headers.authorization.slice(7).trim()
      : null);
  const check = verifyPortalToken(state, raw);
  if (!check.valid) {
    sendJson(res, 401, { error: 'Valid RFSP1 Supplier Portal session token required', code: check.code });
    return null;
  }
  return check.payload;
}

function serveStatic(res, relFile) {
  const safePath = path.normalize(relFile).replace(/^(\.\.[/\\])+/, '');
  const fullPath = path.join(PUBLIC_DIR, safePath);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
    sendJson(res, 404, { error: 'Static asset not found', code: 'NOT_FOUND' });
    return;
  }
  const ext = path.extname(fullPath);
  const buf = fs.readFileSync(fullPath);
  sendBuffer(res, 200, buf, MIME_TYPES[ext] || 'application/octet-stream');
}

function createReachForgeServer({
  dataFile = path.join(__dirname, '..', 'data', 'reachforge-state.json'),
  allowLocalhostWebhooks = false,
} = {}) {
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  async function emitDomainEvent(eventName, payload) {
    sseHub.broadcast(eventName, payload);
    const deliveries = await dispatchEvent(store.getState(), eventName, payload, {
      allowLocalhost: allowLocalhostWebhooks,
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

      // Static routes & zero-leakage portals
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStatic(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStatic(res, 'portal.html');
      }
      if (method === 'GET' && ['/app.js', '/portal.js', '/widget.js', '/styles.css'].includes(pathname)) {
        return serveStatic(res, pathname.slice(1));
      }

      // Public unauthenticated endpoints (zero internal PII/BOM leakage)
      if (method === 'GET' && pathname === '/api/health') {
        const chain = verifyAuditChain(state.auditLog);
        return sendJson(res, 200, {
          ok: true,
          product: 'ReachForge',
          version: state.meta?.version || '1.0.0',
          auditChainValid: chain.valid,
          auditEntries: chain.count,
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(state));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const year = Number(urlObj.searchParams.get('year') || 2026);
        const r = computeComplianceReadiness(state, year);
        return sendJson(res, 200, {
          product: 'ReachForge',
          reportingYear: year,
          readinessPct: r.readinessPct,
          productsPassingGate: r.productsPassingGate,
          productsTotal: r.productsTotal,
          scipCertifiedCount: r.scipCertifiedCount,
          scipRequiredCount: r.scipRequiredCount,
          trackedSubstances: (state.substances || []).length,
        });
      }

      // Public Certificate Offline/Online Verifier Helper
      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const result = verifyCertificateWithJwks(body.token, getJwks(state), body.expectedPrefix || null);
        return sendJson(res, result.valid ? 200 : 400, result);
      }

      // Supplier Portal Login (Public endpoint authenticated by inviteCode + salted scrypt PIN)
      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const inviteCode = String(body.inviteCode || '').trim();
        const pin = String(body.pin || '').trim();
        const invite = (state.portalInvites || []).find((i) => i.inviteCode === inviteCode && i.active);
        if (!invite || !verifyPin(pin, invite.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid supplier portal inviteCode or PIN', code: 'INVALID_PORTAL_CREDENTIALS' });
        }
        const issued = issuePortalToken(state, {
          inviteId: invite.id,
          supplierId: invite.supplierId,
          supplierCode: invite.supplierCode,
          supplierName: invite.supplierName,
          regionCode: invite.regionCode,
          requestedParts: invite.requestedParts || [],
        });
        appendAudit(state, {
          action: 'portal.supplier_logged_in',
          actor: { id: invite.supplierId, name: invite.supplierName, role: 'SUPPLIER_PORTAL' },
          regionCode: invite.regionCode,
          targetId: invite.id,
          details: { supplierCode: invite.supplierCode, jti: issued.jti },
        });
        store.save();
        return sendJson(res, 200, {
          token: issued.token,
          jti: issued.jti,
          expiresAt: issued.expiresAt,
          supplier: {
            supplierId: invite.supplierId,
            supplierCode: invite.supplierCode,
            supplierName: invite.supplierName,
            requestedParts: invite.requestedParts || [],
          },
        });
      }

      // Zero-Leakage Supplier Portal Scoped Endpoints (ONLY /api/portal/session, /api/portal/declarations, /api/portal/evidence)
      if (method === 'GET' && pathname === '/api/portal/session') {
        const claims = requirePortalAuth(req, res, state);
        if (!claims) return;
        const ownDecls = (state.declarations || [])
          .filter((d) => d.supplierId === claims.supplierId)
          .map((d) => ({
            id: d.id,
            partNumber: d.partNumber,
            reportingYear: d.reportingYear,
            ipcClass: d.ipcClass,
            revision: d.revision,
            status: d.status,
            massBalanceDriftBps: d.massBalanceDriftBps,
            createdAt: d.createdAt,
          }));
        const ownDocs = (state.vault?.documents || [])
          .filter((doc) => doc.supplierId === claims.supplierId)
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, {
          supplierId: claims.supplierId,
          supplierCode: claims.supplierCode,
          supplierName: claims.supplierName,
          requestedParts: claims.requestedParts || [],
          declarations: ownDecls,
          vaultDocuments: ownDocs,
        });
      }

      if (method === 'POST' && pathname === '/api/portal/declarations') {
        const claims = requirePortalAuth(req, res, state);
        if (!claims) return;
        const body = await readJsonBody(req);
        const portalActor = {
          id: `portal_${claims.supplierId}`,
          name: claims.supplierName,
          email: `portal+${claims.supplierCode.toLowerCase()}@supplier.external`,
          role: 'SUPPLIER_PORTAL',
        };
        const decl = store.mutate((st) =>
          submitFmdDeclaration(st, portalActor, {
            ...body,
            supplierId: claims.supplierId,
            submittedVia: 'SUPPLIER_PORTAL',
          })
        );
        await emitDomainEvent('declaration.portal_submitted', { declarationId: decl.id, supplierCode: decl.supplierCode, partNumber: decl.partNumber });
        return sendJson(res, 201, { declaration: decl });
      }

      if (method === 'POST' && pathname === '/api/portal/evidence') {
        const claims = requirePortalAuth(req, res, state);
        if (!claims) return;
        const body = await readJsonBody(req);
        const portalActor = {
          id: `portal_${claims.supplierId}`,
          name: claims.supplierName,
          role: 'SUPPLIER_PORTAL',
        };
        const meta = store.mutate((st) =>
          storeVaultDocument(st, portalActor, {
            supplierId: claims.supplierId,
            regionCode: claims.regionCode,
            docType: body.docType || 'ISO17025_LAB_REPORT',
            title: body.title || `Supplier Lab Evidence (${claims.supplierCode})`,
            content: body.content,
            legalHold: false,
          })
        );
        return sendJson(res, 201, { document: meta });
      }

      // Live SSE Stream
      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, res, state, 'overview:read');
        if (!actor) return;
        return sseHub.subscribe(req, res);
      }

      // Executive Overview
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, res, state, 'overview:read');
        if (!actor) return;
        const year = Number(urlObj.searchParams.get('year') || 2026);
        const visibleProducts = (state.products || []).filter((p) => canAccessRegion(actor, p.regionCode));
        const productEvals = visibleProducts.map((p) => evaluateProductCompliance(state, p, year));
        const readiness = computeComplianceReadiness(state, year);
        const chain = verifyAuditChain(state.auditLog);
        return sendJson(res, 200, {
          actor: { id: actor.id, name: actor.name, role: actor.role, regionScope: actor.regionScope },
          reportingYear: year,
          kpis: {
            readinessPct: readiness.readinessPct,
            productsTotal: visibleProducts.length,
            productsPassingGate: productEvals.filter((e) => e.gateStatus === 'PASS').length,
            productsBlocked: productEvals.filter((e) => e.gateStatus === 'BLOCKED').length,
            trackedSubstances: (state.substances || []).length,
            svhcArticlesTotal: productEvals.reduce((acc, e) => acc + e.svhcArticles.length, 0),
            scipCertifiedCount: (state.scipDossiers || []).filter((d) => canAccessRegion(actor, d.regionCode) && d.status === 'CERTIFIED').length,
            openCaps: (state.caps || []).filter((c) => canAccessRegion(actor, c.regionCode) && c.status !== 'CLOSED_VERIFIED').length,
            vaultDocuments: (state.vault?.documents || []).filter((d) => canAccessRegion(actor, d.regionCode) && !d.shredded).length,
            auditChainValid: chain.valid,
          },
          readiness,
          productEvaluations: productEvals,
          regionFreezes: state.regionFreezes || {},
        });
      }

      // Utility Calculators (CAS Checksum & BigInt Homogeneous PPM)
      if (method === 'POST' && pathname === '/api/tools/validate-cas') {
        const actor = requireAuth(req, res, state, 'substances:read');
        if (!actor) return;
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateCasNumber(body.casNumber));
      }

      if (method === 'POST' && pathname === '/api/tools/calculate-ppm') {
        const actor = requireAuth(req, res, state, 'substances:read');
        if (!actor) return;
        const body = await readJsonBody(req);
        return sendJson(res, 200, calculateHomogeneousConcentration(body));
      }

      // Products & Market-Release Gate
      if (method === 'GET' && pathname === '/api/products') {
        const actor = requireAuth(req, res, state, 'products:read');
        if (!actor) return;
        const year = Number(urlObj.searchParams.get('year') || 2026);
        const items = (state.products || [])
          .filter((p) => canAccessRegion(actor, p.regionCode))
          .map((p) => ({ ...p, evaluation: evaluateProductCompliance(state, p, year) }));
        return sendJson(res, 200, { products: items });
      }

      if (method === 'POST' && pathname === '/api/products') {
        const actor = requireAuth(req, res, state, 'products:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        if (!canAccessRegion(actor, body.regionCode || 'EU')) {
          return sendJson(res, 403, { error: 'Region scope violation', code: 'REGION_SCOPE_FORBIDDEN' });
        }
        const product = store.mutate((st) => registerProduct(st, actor, body));
        await emitDomainEvent('product.registered', { productId: product.id, sku: product.sku });
        return sendJson(res, 201, { product });
      }

      if (method === 'GET' && pathname === '/api/gate/release') {
        const actor = requireAuth(req, res, state, 'products:read');
        if (!actor) return;
        const sku = String(urlObj.searchParams.get('productSku') || '').trim().toUpperCase();
        const year = Number(urlObj.searchParams.get('year') || 2026);
        const product = (state.products || []).find((p) => p.sku === sku || p.id === sku);
        if (!product) {
          return sendJson(res, 404, { error: `Product ${sku} not found`, code: 'PRODUCT_NOT_FOUND' });
        }
        if (!canAccessRegion(actor, product.regionCode)) {
          return sendJson(res, 403, { error: 'Region scope violation', code: 'REGION_SCOPE_FORBIDDEN' });
        }
        const evaluation = evaluateProductCompliance(state, product, year);
        return sendJson(res, 200, evaluation);
      }

      // Suppliers
      if (method === 'GET' && pathname === '/api/suppliers') {
        const actor = requireAuth(req, res, state, 'suppliers:read');
        if (!actor) return;
        const suppliers = (state.suppliers || []).filter((s) => canAccessRegion(actor, s.regionCode));
        return sendJson(res, 200, { suppliers });
      }

      if (method === 'POST' && pathname === '/api/suppliers') {
        const actor = requireAuth(req, res, state, 'suppliers:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        if (!canAccessRegion(actor, body.regionCode || 'EU')) {
          return sendJson(res, 403, { error: 'Region scope violation', code: 'REGION_SCOPE_FORBIDDEN' });
        }
        const supplier = store.mutate((st) => registerSupplier(st, actor, body));
        return sendJson(res, 201, { supplier });
      }

      // Regulated Substances & RoHS Exemptions
      if (method === 'GET' && pathname === '/api/substances') {
        const actor = requireAuth(req, res, state, 'substances:read');
        if (!actor) return;
        return sendJson(res, 200, { substances: state.substances || [] });
      }

      if (method === 'POST' && pathname === '/api/substances') {
        const actor = requireAuth(req, res, state, 'substances:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const substance = store.mutate((st) => registerSubstance(st, actor, body));
        return sendJson(res, 201, { substance });
      }

      const certSubMatch = pathname.match(/^\/api\/substances\/([^/]+)\/certify$/);
      if (method === 'POST' && certSubMatch) {
        const actor = requireAuth(req, res, state, 'substances:certify');
        if (!actor) return;
        const substance = store.mutate((st) => certifySubstance(st, actor, decodeURIComponent(certSubMatch[1])));
        await emitDomainEvent('substance.certified', { substanceId: substance.id, casNumber: substance.casNumber });
        return sendJson(res, 200, { substance });
      }

      if (method === 'GET' && pathname === '/api/exemptions') {
        const actor = requireAuth(req, res, state, 'exemptions:read');
        if (!actor) return;
        const asOf = urlObj.searchParams.get('asOf') || new Date().toISOString();
        const exemptions = (state.exemptions || []).map((e) => ({ ...e, evaluation: evaluateExemptionStatus(e, asOf) }));
        return sendJson(res, 200, { exemptions });
      }

      if (method === 'POST' && pathname === '/api/exemptions') {
        const actor = requireAuth(req, res, state, 'exemptions:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const exemption = store.mutate((st) => registerExemption(st, actor, body));
        return sendJson(res, 201, { exemption });
      }

      // IPC-1752A FMD Declarations & Linter
      if (method === 'POST' && pathname === '/api/declarations/lint') {
        const actor = requireAuth(req, res, state, 'declarations:read');
        if (!actor) return;
        const body = await readJsonBody(req);
        const lint = lintFmdDeclaration(body, state.substances || [], state.exemptions || [], body.asOfDate);
        return sendJson(res, 200, lint);
      }

      if (method === 'GET' && pathname === '/api/declarations') {
        const actor = requireAuth(req, res, state, 'declarations:read');
        if (!actor) return;
        const declarations = (state.declarations || []).filter((d) => canAccessRegion(actor, d.regionCode));
        return sendJson(res, 200, { declarations });
      }

      if (method === 'POST' && pathname === '/api/declarations') {
        const actor = requireAuth(req, res, state, 'declarations:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const sup = (state.suppliers || []).find((s) => s.id === body.supplierId || s.code === body.supplierCode);
        if (sup && !canAccessRegion(actor, sup.regionCode)) {
          return sendJson(res, 403, { error: 'Region scope violation', code: 'REGION_SCOPE_FORBIDDEN' });
        }
        const declaration = store.mutate((st) => submitFmdDeclaration(st, actor, body));
        await emitDomainEvent('declaration.submitted', { declarationId: declaration.id, partNumber: declaration.partNumber });
        return sendJson(res, 201, { declaration });
      }

      const certDeclMatch = pathname.match(/^\/api\/declarations\/([^/]+)\/certify$/);
      if (method === 'POST' && certDeclMatch) {
        const actor = requireAuth(req, res, state, 'declarations:certify');
        if (!actor) return;
        const id = decodeURIComponent(certDeclMatch[1]);
        const target = (state.declarations || []).find((d) => d.id === id);
        if (target && !canAccessRegion(actor, target.regionCode)) {
          return sendJson(res, 403, { error: 'Region scope violation', code: 'REGION_SCOPE_FORBIDDEN' });
        }
        const declaration = store.mutate((st) => certifyFmdDeclaration(st, actor, id));
        await emitDomainEvent('declaration.certified', { declarationId: declaration.id, partNumber: declaration.partNumber });
        return sendJson(res, 200, { declaration });
      }

      // ISO/IEC 17025 Lab Reports
      if (method === 'GET' && pathname === '/api/lab-reports') {
        const actor = requireAuth(req, res, state, 'labreports:read');
        if (!actor) return;
        const labReports = (state.labReports || []).filter((r) => canAccessRegion(actor, r.regionCode));
        return sendJson(res, 200, { labReports });
      }

      if (method === 'POST' && pathname === '/api/lab-reports') {
        const actor = requireAuth(req, res, state, 'labreports:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const report = store.mutate((st) => registerLabReport(st, actor, body));
        return sendJson(res, 201, { labReport: report });
      }

      // Corrective Action Plans (CAPs)
      if (method === 'GET' && pathname === '/api/caps') {
        const actor = requireAuth(req, res, state, 'caps:read');
        if (!actor) return;
        const caps = (state.caps || []).filter((c) => canAccessRegion(actor, c.regionCode));
        return sendJson(res, 200, { caps });
      }

      if (method === 'POST' && pathname === '/api/caps') {
        const actor = requireAuth(req, res, state, 'caps:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const cap = store.mutate((st) => createCap(st, actor, body));
        await emitDomainEvent('cap.created', { capId: cap.id, productSku: cap.productSku });
        return sendJson(res, 201, { cap });
      }

      const verifyCapMatch = pathname.match(/^\/api\/caps\/([^/]+)\/verify$/);
      if (method === 'POST' && verifyCapMatch) {
        const actor = requireAuth(req, res, state, 'caps:certify');
        if (!actor) return;
        const body = await readJsonBody(req);
        const cap = store.mutate((st) => verifyCap(st, actor, decodeURIComponent(verifyCapMatch[1]), body.notes));
        await emitDomainEvent('cap.verified', { capId: cap.id, status: cap.status });
        return sendJson(res, 200, { cap });
      }

      // ECHA SCIP & EU RoHS DoC Dossiers
      if (method === 'GET' && pathname === '/api/scip') {
        const actor = requireAuth(req, res, state, 'scip:read');
        if (!actor) return;
        const dossiers = (state.scipDossiers || []).filter((d) => canAccessRegion(actor, d.regionCode));
        return sendJson(res, 200, { dossiers });
      }

      if (method === 'POST' && pathname === '/api/scip') {
        const actor = requireAuth(req, res, state, 'scip:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const prod = (state.products || []).find((p) => p.id === body.productId || p.sku === body.productSku);
        if (prod && !canAccessRegion(actor, prod.regionCode)) {
          return sendJson(res, 403, { error: 'Region scope violation', code: 'REGION_SCOPE_FORBIDDEN' });
        }
        const dossier = store.mutate((st) => compileScipDossier(st, actor, body));
        return sendJson(res, 201, { dossier });
      }

      const certScipMatch = pathname.match(/^\/api\/scip\/([^/]+)\/certify$/);
      if (method === 'POST' && certScipMatch) {
        const actor = requireAuth(req, res, state, 'scip:certify');
        if (!actor) return;
        const dossier = store.mutate((st) => certifyScipDossier(st, actor, decodeURIComponent(certScipMatch[1])));
        await emitDomainEvent('scip.certified', { dossierId: dossier.id, productSku: dossier.productSku });
        return sendJson(res, 200, { dossier });
      }

      const scipIuclidMatch = pathname.match(/^\/api\/scip\/([^/]+)\/iuclid$/);
      if (method === 'GET' && scipIuclidMatch) {
        const actor = requireAuth(req, res, state, 'scip:read');
        if (!actor) return;
        const dossier = (state.scipDossiers || []).find((d) => d.id === decodeURIComponent(scipIuclidMatch[1]));
        if (!dossier) return sendJson(res, 404, { error: 'SCIP dossier not found', code: 'SCIP_DOSSIER_NOT_FOUND' });
        if (!canAccessRegion(actor, dossier.regionCode)) {
          return sendJson(res, 403, { error: 'Region scope violation', code: 'REGION_SCOPE_FORBIDDEN' });
        }
        return sendJson(res, 200, dossier.iuclidPayload);
      }

      // Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, res, state, 'waivers:read');
        if (!actor) return;
        const waivers = (state.waivers || []).filter((w) => canAccessRegion(actor, w.regionCode));
        return sendJson(res, 200, { waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, res, state, 'waivers:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const waiver = store.mutate((st) => requestWaiver(st, actor, body));
        return sendJson(res, 201, { waiver });
      }

      const approveWaiverMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && approveWaiverMatch) {
        const actor = requireAuth(req, res, state, 'waivers:approve');
        if (!actor) return;
        const waiver = store.mutate((st) => approveWaiver(st, actor, decodeURIComponent(approveWaiverMatch[1])));
        await emitDomainEvent('waiver.approved', { waiverId: waiver.id, productSku: waiver.productSku });
        return sendJson(res, 200, { waiver });
      }

      // Governance Region Freeze
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, res, state, 'governance:freeze');
        if (!actor) return;
        const body = await readJsonBody(req);
        const freeze = store.mutate((st) => setRegionFreeze(st, actor, body.regionCode, body.frozen, body.reason));
        await emitDomainEvent('governance.freeze_updated', freeze);
        return sendJson(res, 200, { freeze });
      }

      // Posture Radar (24h Cooldown + RFPS1)
      if (method === 'POST' && pathname === '/api/radar/sweep') {
        const actor = requireAuth(req, res, state, 'radar:run');
        if (!actor) return;
        const body = await readJsonBody(req);
        const sweep = store.mutate((st) => runPostureRadar(st, actor, body));
        await emitDomainEvent('radar.sweep_completed', { sweepId: sweep.id, readinessPct: sweep.readinessPct, alertCount: sweep.alertCount });
        return sendJson(res, 200, { sweep });
      }

      // AES-256-GCM AAD Evidence Vault
      if (method === 'GET' && pathname === '/api/vault/documents') {
        const actor = requireAuth(req, res, state, 'vault:read');
        if (!actor) return;
        const docs = (state.vault?.documents || [])
          .filter((d) => canAccessRegion(actor, d.regionCode))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, { activeKekId: state.vault?.activeKekId, documents: docs });
      }

      if (method === 'POST' && pathname === '/api/vault/documents') {
        const actor = requireAuth(req, res, state, 'vault:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const doc = store.mutate((st) => storeVaultDocument(st, actor, body));
        return sendJson(res, 201, { document: doc });
      }

      const decryptMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/decrypt$/);
      if (method === 'POST' && decryptMatch) {
        const actor = requireAuth(req, res, state, 'vault:decrypt');
        if (!actor) return;
        const docId = decodeURIComponent(decryptMatch[1]);
        const target = (state.vault?.documents || []).find((d) => d.id === docId);
        if (target && !canAccessRegion(actor, target.regionCode)) {
          return sendJson(res, 403, { error: 'Region scope violation', code: 'REGION_SCOPE_FORBIDDEN' });
        }
        const result = store.mutate((st) => decryptVaultDocument(st, actor, docId));
        return sendJson(res, 200, result);
      }

      const holdMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/hold$/);
      if (method === 'POST' && holdMatch) {
        const actor = requireAuth(req, res, state, 'vault:hold');
        if (!actor) return;
        const body = await readJsonBody(req);
        const doc = store.mutate((st) => setLegalHold(st, actor, decodeURIComponent(holdMatch[1]), body.legalHold, body.reason));
        return sendJson(res, 200, { document: doc });
      }

      const shredMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/shred$/);
      if (method === 'POST' && shredMatch) {
        const actor = requireAuth(req, res, state, 'vault:shred');
        if (!actor) return;
        const doc = store.mutate((st) => shredVaultDocument(st, actor, decodeURIComponent(shredMatch[1])));
        return sendJson(res, 200, { document: doc });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, res, state, 'vault:rotate');
        if (!actor) return;
        const result = store.mutate((st) => rotateVaultKek(st, actor));
        return sendJson(res, 200, result);
      }

      // Admin Portal Invites & JTI Revocation
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, res, state, 'portal:admin');
        if (!actor) return;
        const invites = (state.portalInvites || [])
          .filter((i) => canAccessRegion(actor, i.regionCode))
          .map(({ pinHash, ...rest }) => rest);
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, res, state, 'portal:admin');
        if (!actor) return;
        const body = await readJsonBody(req);
        const supplier = (state.suppliers || []).find((s) => s.id === body.supplierId || s.code === body.supplierCode);
        if (!supplier) return sendJson(res, 404, { error: 'Supplier not found', code: 'SUPPLIER_NOT_FOUND' });
        const pin = String(body.pin || '654321').trim();
        const inviteCode = String(body.inviteCode || `RF-${supplier.code}-${randomId('p').slice(-4).toUpperCase()}`).trim();
        const invite = store.mutate((st) => {
          if (!Array.isArray(st.portalInvites)) st.portalInvites = [];
          const rec = {
            id: randomId('pinv'),
            supplierId: supplier.id,
            supplierCode: supplier.code,
            supplierName: supplier.name,
            regionCode: supplier.regionCode,
            inviteCode,
            pinHash: hashPin(pin),
            active: true,
            requestedParts: Array.isArray(body.requestedParts) ? body.requestedParts : [],
            createdBy: actor.email || actor.name,
            createdAt: new Date().toISOString(),
          };
          st.portalInvites.push(rec);
          appendAudit(st, {
            action: 'portal.invite_created',
            actor,
            regionCode: supplier.regionCode,
            targetId: rec.id,
            details: { supplierCode: supplier.code, inviteCode },
          });
          return rec;
        });
        const { pinHash, ...safe } = invite;
        return sendJson(res, 201, { invite: safe });
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        const actor = requireAuth(req, res, state, 'portal:admin');
        if (!actor) return;
        const body = await readJsonBody(req);
        const jti = String(body.jti || '').trim();
        if (!jti) return sendJson(res, 400, { error: 'jti is required', code: 'MISSING_JTI' });
        store.mutate((st) => {
          if (!Array.isArray(st.security.revokedPortalJtis)) st.security.revokedPortalJtis = [];
          if (!st.security.revokedPortalJtis.includes(jti)) {
            st.security.revokedPortalJtis.push(jti);
          }
          appendAudit(st, { action: 'portal.token_revoked', actor, targetId: jti, details: { jti } });
        });
        return sendJson(res, 200, { revoked: true, jti });
      }

      // Webhooks & Replay
      if (method === 'GET' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, res, state, 'webhooks:read');
        if (!actor) return;
        return sendJson(res, 200, { webhooks: state.webhooks || [], deliveries: (state.webhookDeliveries || []).slice(-50) });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, res, state, 'webhooks:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const webhook = store.mutate((st) => createWebhookEndpoint(st, actor, body, { allowLocalhost: allowLocalhostWebhooks }));
        return sendJson(res, 201, { webhook });
      }

      const rotWhMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && rotWhMatch) {
        const actor = requireAuth(req, res, state, 'webhooks:write');
        if (!actor) return;
        const webhook = store.mutate((st) => rotateWebhookSecret(st, actor, decodeURIComponent(rotWhMatch[1])));
        return sendJson(res, 200, { webhook });
      }

      const replayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && replayMatch) {
        const actor = requireAuth(req, res, state, 'webhooks:write');
        if (!actor) return;
        const delivery = await replayDelivery(state, actor, decodeURIComponent(replayMatch[1]), {
          allowLocalhost: allowLocalhostWebhooks,
        });
        store.save();
        return sendJson(res, 200, { delivery });
      }

      // JWKS Dual-Key Rotation
      if (method === 'POST' && pathname === '/api/security/keys/rotate') {
        const actor = requireAuth(req, res, state, 'keys:rotate');
        if (!actor) return;
        const jwks = store.mutate((st) => rotateSigningKeys(st, actor));
        return sendJson(res, 200, { jwks });
      }

      // Tamper-Evident Audit Log
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, res, state, 'audit:read');
        if (!actor) return;
        const verification = verifyAuditChain(state.auditLog);
        const entries = (state.auditLog || []).filter((e) => !e.regionCode || canAccessRegion(actor, e.regionCode));
        return sendJson(res, 200, { verification, entries: entries.slice(-200) });
      }

      // Exports (Raw UTF-8 BOM CSVs + XSS-Safe Printable A4 EU DoC & SCIP Pack)
      if (method === 'GET' && pathname === '/api/exports/substances.csv') {
        const actor = requireAuth(req, res, state, 'exports:read');
        if (!actor) return;
        const csv = exportSubstancesCsv(state);
        return sendBuffer(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="reachforge-substances.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/declarations.csv') {
        const actor = requireAuth(req, res, state, 'exports:read');
        if (!actor) return;
        const csv = exportDeclarationsCsv(state, actor);
        return sendBuffer(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="reachforge-fmd-declarations.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/bom-compliance.csv') {
        const actor = requireAuth(req, res, state, 'exports:read');
        if (!actor) return;
        const year = Number(urlObj.searchParams.get('year') || 2026);
        const csv = exportBomComplianceCsv(state, actor, year);
        return sendBuffer(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="reachforge-bom-compliance.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/doc-pack.html') {
        const actor = requireAuth(req, res, state, 'exports:read');
        if (!actor) return;
        const productSku = urlObj.searchParams.get('productSku') || null;
        const year = Number(urlObj.searchParams.get('year') || 2026);
        const html = renderEuDocAndScipPackHtml(state, actor, { productSku, reportingYear: year });
        return sendBuffer(res, 200, Buffer.from(html, 'utf8'), 'text/html; charset=utf-8');
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
        ...(err.blockers ? { blockers: err.blockers } : {}),
        ...(err.lint ? { lint: err.lint } : {}),
        ...(err.retryAfterSec ? { retryAfterSec: err.retryAfterSec } : {}),
      });
    }
  });

  server.store = store;
  server.sseHub = sseHub;
  server.shutdown = () =>
    new Promise((resolve) => {
      sseHub.closeAll();
      server.close(() => resolve());
    });

  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3089);
  const dataFile = process.env.REACHFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'reachforge-state.json');
  const allowLocalhostWebhooks = process.env.ALLOW_LOCALHOST_WEBHOOKS === 'true';
  const server = createReachForgeServer({ dataFile, allowLocalhostWebhooks });
  server.listen(port, '127.0.0.1', () => {
    console.log(`ReachForge Chemical Compliance Studio running on http://127.0.0.1:${port}`);
  });
}

module.exports = { createReachForgeServer };
