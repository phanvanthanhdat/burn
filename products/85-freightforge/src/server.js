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
  listStatutoryFrameworks,
  NMFC_DENSITY_TABLE,
  calculateDimAndNmfc,
  evaluateOsraCompliance,
  calculateFtlDetention,
  lintCarrierInvoice,
} = require('./tariff-engine');
const {
  createRateCard,
  registerShipment,
  auditFreightInvoice,
  certifyFreightInvoice,
} = require('./audit-engine');
const {
  createCarrierClaim,
  submitCarrierClaim,
  resolveCarrierClaim,
  evaluateApReleaseGate,
  prepareSettlementBatch,
  certifySettlementBatch,
  createExceptionWaiver,
  approveExceptionWaiver,
  revokeExceptionWaiver,
  setGlobalAuditFreeze,
  runRecoveryRadar,
} = require('./claim-engine');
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
  exportInvoicesCsv,
  exportClaimsCsv,
  exportJournalEntriesCsv,
  exportCarrierScorecardCsv,
  exportClaimDossierText,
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
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(text);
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

function authenticateApiKey(state, req) {
  const headerKey = req.headers['x-api-key'];
  const auth = req.headers.authorization || '';
  const bearer = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  const raw = (headerKey || bearer || '').trim();
  if (!raw) return null;
  return (state.apiKeys || []).find((k) => k.key === raw) || null;
}

function requireAuth(state, req, perm) {
  const actor = authenticateApiKey(state, req);
  if (!actor) {
    const err = new Error('Authentication required');
    err.status = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  if (perm && !hasPermission(actor, perm)) {
    const err = new Error(`Insufficient role permissions for ${perm}`);
    err.status = 403;
    err.code = 'FORBIDDEN';
    throw err;
  }
  return actor;
}

function enforceRegionAccess(actor, regionCode) {
  if (!canAccessRegion(actor, regionCode)) {
    const err = new Error(`Regional RBAC scope blocks access to region ${regionCode}`);
    err.status = 403;
    err.code = 'REGION_SCOPE_FORBIDDEN';
    throw err;
  }
}

function authenticatePortal(state, req) {
  const auth = req.headers.authorization || '';
  const bearer = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  const raw = (req.headers['x-portal-token'] || bearer || '').trim();
  if (!raw) {
    const err = new Error('Carrier portal token required');
    err.status = 401;
    err.code = 'PORTAL_AUTH_REQUIRED';
    throw err;
  }
  const verified = verifyPortalToken(state, raw);
  if (!verified.valid) {
    const err = new Error(`Portal token rejected: ${verified.code}`);
    err.status = 401;
    err.code = verified.code;
    throw err;
  }
  return verified.payload;
}

function serveStaticFile(res, relPath) {
  const safePath = path.normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, '');
  const fullPath = path.join(PUBLIC_DIR, safePath);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
    sendText(res, 404, 'Not Found');
    return;
  }
  const ext = path.extname(fullPath).toLowerCase();
  const contentType = CONTENT_TYPES[ext] || 'application/octet-stream';
  const content = fs.readFileSync(fullPath, 'utf8');
  sendText(res, 200, content, contentType);
}

function computeOverview(state, actor) {
  const rateCards = (state.rateCards || []).filter((r) => canAccessRegion(actor, r.regionCode));
  const shipments = (state.shipments || []).filter((s) => canAccessRegion(actor, s.regionCode));
  const invoices = (state.invoices || []).filter((i) => canAccessRegion(actor, i.regionCode));
  const claims = (state.claims || []).filter((c) => canAccessRegion(actor, c.regionCode));
  const settlements = (state.settlements || []).filter((s) => canAccessRegion(actor, s.regionCode));

  const totalBilledCents = invoices.reduce((a, i) => a + (i.billedTotalCents || 0), 0);
  const totalPayableCents = invoices.reduce((a, i) => a + (i.auditedPayableCents || 0), 0);
  const totalOverchargeCents = invoices.reduce((a, i) => a + (i.overchargeCents || 0), 0);
  const totalClaimedCents = claims.reduce((a, c) => a + (c.claimedAmountCents || 0), 0);
  const totalRecoveredCents = claims.reduce((a, c) => a + (c.recoveredAmountCents || 0), 0);
  const cleanCount = invoices.filter((i) => i.overchargeCents === 0 && i.status !== 'BLOCKED_OSRA_INVALID').length;
  const accuracyBps = invoices.length > 0 ? Math.round((cleanCount * 10000) / invoices.length) : 10000;
  const osraBlockedCount = invoices.filter((i) => i.status === 'BLOCKED_OSRA_INVALID').length;
  const chain = verifyAuditChain(state.auditLog || []);

  return {
    actor: {
      id: actor.id,
      name: actor.name,
      email: actor.email,
      role: actor.role,
      regionScope: actor.regionScope || 'ALL',
    },
    kpis: {
      carrierRateCards: rateCards.length,
      shipmentsTracked: shipments.length,
      invoicesAudited: invoices.length,
      totalBilledCents,
      totalPayableCents,
      totalOverchargeCents,
      totalClaimedCents,
      totalRecoveredCents,
      carrierAccuracyBps: accuracyBps,
      osraBlockedCount,
      openClaims: claims.filter((c) => ['DRAFT', 'SUBMITTED'].includes(c.status)).length,
      certifiedSettlements: settlements.filter((s) => s.status === 'CERTIFIED_RELEASED').length,
    },
    governance: state.governance,
    auditChain: chain,
    lastRadarRun: state.radar?.lastRun || null,
  };
}

function createAppServer(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'freightforge-state.json');
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = urlObj.pathname;
      const method = req.method.toUpperCase();
      const state = store.getState();
      ensureSigningKeys(state);

      // Static UI & Assets
      if (method === 'GET' && pathname === '/') return serveStaticFile(res, 'index.html');
      if (method === 'GET' && pathname === '/portal') return serveStaticFile(res, 'portal.html');
      if (method === 'GET' && ['/styles.css', '/app.js', '/portal.js', '/widget.js'].includes(pathname)) {
        return serveStaticFile(res, pathname.slice(1));
      }

      // Public Well-Known, Health & Widget Endpoints
      if (method === 'GET' && pathname === '/api/health') {
        return sendJson(res, 200, {
          ok: true,
          product: 'FreightForge',
          version: '1.0.0',
          uptimeSeconds: Math.floor(process.uptime()),
          auditChainValid: verifyAuditChain(state.auditLog || []).valid,
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(state));
      }

      if (method === 'GET' && pathname === '/api/widget/posture') {
        const invs = state.invoices || [];
        const totalOver = invs.reduce((a, i) => a + (i.overchargeCents || 0), 0);
        const totalRec = (state.claims || []).reduce((a, c) => a + (c.recoveredAmountCents || 0), 0);
        return sendJson(res, 200, {
          product: 'FreightForge',
          status: state.radar?.lastRun?.status || 'HEALTHY',
          auditedInvoices: invs.length,
          totalOverchargeCents: totalOver,
          totalRecoveredCents: totalRec,
          certifiedSettlements: (state.settlements || []).filter((s) => s.status === 'CERTIFIED_RELEASED').length,
        });
      }

      if (method === 'GET' && pathname === '/api/widget/invoice-check') {
        const invoiceNumber = urlObj.searchParams.get('invoiceNumber') || '';
        const invoiceId = urlObj.searchParams.get('invoiceId') || '';
        const gate = evaluateApReleaseGate(state, { invoiceId: invoiceId || undefined, invoiceNumber: invoiceNumber || undefined });
        return sendJson(res, 200, {
          found: gate.found,
          invoiceNumber: gate.invoiceNumber || invoiceNumber,
          scac: gate.scac || null,
          decision: gate.decision,
          overchargeCents: gate.overchargeCents || 0,
          blockerCount: gate.blockerCount || (gate.blockers ? gate.blockers.length : 0),
        });
      }

      // SSE Real-Time Event Stream
      if (method === 'GET' && pathname === '/api/events') {
        const keyFromQuery = urlObj.searchParams.get('apiKey');
        if (keyFromQuery && !req.headers['x-api-key']) req.headers['x-api-key'] = keyFromQuery;
        requireAuth(state, req, 'overview:read');
        sseHub.subscribe(req, res);
        return;
      }

      // Overview & Statutory Rules
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(state, req, 'overview:read');
        return sendJson(res, 200, computeOverview(state, actor));
      }

      if (method === 'GET' && pathname === '/api/statutes') {
        requireAuth(state, req, 'overview:read');
        return sendJson(res, 200, {
          frameworks: listStatutoryFrameworks(),
          nmfcDensityTable: NMFC_DENSITY_TABLE,
        });
      }

      if (method === 'POST' && pathname === '/api/tariffs/calc-dim-nmfc') {
        requireAuth(state, req, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, calculateDimAndNmfc(body));
      }

      if (method === 'POST' && pathname === '/api/tariffs/osra-check') {
        requireAuth(state, req, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, evaluateOsraCompliance(body));
      }

      if (method === 'POST' && pathname === '/api/tariffs/detention-calc') {
        requireAuth(state, req, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, calculateFtlDetention(body));
      }

      if (method === 'POST' && pathname === '/api/tariffs/lint-invoice') {
        requireAuth(state, req, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, lintCarrierInvoice(body));
      }

      // Rate Cards
      if (method === 'GET' && pathname === '/api/rate-cards') {
        const actor = requireAuth(state, req, 'ratecards:read');
        const items = (state.rateCards || []).filter((r) => canAccessRegion(actor, r.regionCode));
        return sendJson(res, 200, { rateCards: items });
      }

      if (method === 'POST' && pathname === '/api/rate-cards') {
        const actor = requireAuth(state, req, 'ratecards:write');
        const body = await readJsonBody(req);
        enforceRegionAccess(actor, body.regionCode || 'US_WEST');
        const rc = store.mutate((st) => createRateCard(st, actor, body));
        sseHub.broadcast('ratecard.created', { id: rc.id, scac: rc.scac, mode: rc.mode });
        return sendJson(res, 201, { rateCard: rc });
      }

      // Shipments
      if (method === 'GET' && pathname === '/api/shipments') {
        const actor = requireAuth(state, req, 'shipments:read');
        const items = (state.shipments || []).filter((s) => canAccessRegion(actor, s.regionCode));
        return sendJson(res, 200, { shipments: items });
      }

      if (method === 'POST' && pathname === '/api/shipments') {
        const actor = requireAuth(state, req, 'shipments:write');
        const body = await readJsonBody(req);
        const rc = (state.rateCards || []).find((r) => r.id === body.rateCardId);
        if (rc) enforceRegionAccess(actor, body.regionCode || rc.regionCode);
        const shp = store.mutate((st) => registerShipment(st, actor, body));
        sseHub.broadcast('shipment.registered', { id: shp.id, scac: shp.scac, bolNumber: shp.bolNumber });
        return sendJson(res, 201, { shipment: shp });
      }

      // Freight Invoices & Audit
      if (method === 'GET' && pathname === '/api/invoices') {
        const actor = requireAuth(state, req, 'invoices:read');
        const items = (state.invoices || []).filter((i) => canAccessRegion(actor, i.regionCode));
        return sendJson(res, 200, { invoices: items });
      }

      if (method === 'POST' && pathname === '/api/invoices/audit') {
        const actor = requireAuth(state, req, 'invoices:write');
        const body = await readJsonBody(req);
        const shp = (state.shipments || []).find((s) => s.id === body.shipmentId);
        if (shp) enforceRegionAccess(actor, shp.regionCode);
        const result = store.mutate((st) => auditFreightInvoice(st, actor, body));
        sseHub.broadcast('invoice.audited', {
          id: result.invoice.id,
          invoiceNumber: result.invoice.invoiceNumber,
          overchargeCents: result.invoice.overchargeCents,
          status: result.invoice.status,
        });
        await dispatchEvent(
          state,
          result.invoice.overchargeCents > 0 ? 'invoice.overcharge_detected' : 'invoice.audited_clean',
          {
            invoiceId: result.invoice.id,
            invoiceNumber: result.invoice.invoiceNumber,
            scac: result.invoice.scac,
            overchargeCents: result.invoice.overchargeCents,
            status: result.invoice.status,
          },
          { allowLocalhost: allowLocalhostWebhooks }
        );
        store.save();
        return sendJson(res, 201, result);
      }

      const certInvoiceMatch = pathname.match(/^\/api\/invoices\/([^/]+)\/certify$/);
      if (method === 'POST' && certInvoiceMatch) {
        const actor = requireAuth(state, req, 'invoices:certify');
        const invoiceId = decodeURIComponent(certInvoiceMatch[1]);
        const target = (state.invoices || []).find((i) => i.id === invoiceId);
        if (target) enforceRegionAccess(actor, target.regionCode);
        const result = store.mutate((st) => certifyFreightInvoice(st, actor, invoiceId));
        sseHub.broadcast('invoice.certified', { id: result.invoice.id, invoiceNumber: result.invoice.invoiceNumber });
        await dispatchEvent(
          state,
          'invoice.certified',
          { invoiceId: result.invoice.id, invoiceNumber: result.invoice.invoiceNumber, certificate: result.certificate.token },
          { allowLocalhost: allowLocalhostWebhooks }
        );
        store.save();
        return sendJson(res, 200, result);
      }

      // Claims (Carmack / GSR / Overcharge / OSRA)
      if (method === 'GET' && pathname === '/api/claims') {
        const actor = requireAuth(state, req, 'claims:read');
        const items = (state.claims || []).filter((c) => canAccessRegion(actor, c.regionCode));
        return sendJson(res, 200, { claims: items });
      }

      if (method === 'POST' && pathname === '/api/claims') {
        const actor = requireAuth(state, req, 'claims:write');
        const body = await readJsonBody(req);
        const inv = body.invoiceId ? (state.invoices || []).find((i) => i.id === body.invoiceId) : null;
        const shp = body.shipmentId ? (state.shipments || []).find((s) => s.id === body.shipmentId) : null;
        const region = body.regionCode || inv?.regionCode || shp?.regionCode || 'US_WEST';
        enforceRegionAccess(actor, region);
        const claim = store.mutate((st) => createCarrierClaim(st, actor, body));
        sseHub.broadcast('claim.created', { id: claim.id, claimNumber: claim.claimNumber, claimType: claim.claimType });
        return sendJson(res, 201, { claim });
      }

      const submitClaimMatch = pathname.match(/^\/api\/claims\/([^/]+)\/submit$/);
      if (method === 'POST' && submitClaimMatch) {
        const actor = requireAuth(state, req, 'claims:submit');
        const claimId = decodeURIComponent(submitClaimMatch[1]);
        const target = (state.claims || []).find((c) => c.id === claimId);
        if (target) enforceRegionAccess(actor, target.regionCode);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => submitCarrierClaim(st, actor, claimId, body));
        sseHub.broadcast('claim.submitted', { id: result.claim.id, claimNumber: result.claim.claimNumber });
        await dispatchEvent(
          state,
          'claim.submitted',
          { claimId: result.claim.id, claimNumber: result.claim.claimNumber, certificate: result.certificate.token },
          { allowLocalhost: allowLocalhostWebhooks }
        );
        store.save();
        return sendJson(res, 200, result);
      }

      const resolveClaimMatch = pathname.match(/^\/api\/claims\/([^/]+)\/resolve$/);
      if (method === 'POST' && resolveClaimMatch) {
        const actor = requireAuth(state, req, 'claims:resolve');
        const claimId = decodeURIComponent(resolveClaimMatch[1]);
        const target = (state.claims || []).find((c) => c.id === claimId);
        if (target) enforceRegionAccess(actor, target.regionCode);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => resolveCarrierClaim(st, actor, claimId, body));
        sseHub.broadcast('claim.resolved', {
          id: result.claim.id,
          outcome: result.claim.status,
          recoveredAmountCents: result.claim.recoveredAmountCents,
        });
        return sendJson(res, 200, result);
      }

      // AP Settlements
      if (method === 'GET' && pathname === '/api/settlements') {
        const actor = requireAuth(state, req, 'settlements:read');
        const items = (state.settlements || []).filter((s) => canAccessRegion(actor, s.regionCode));
        return sendJson(res, 200, { settlements: items });
      }

      if (method === 'POST' && pathname === '/api/settlements/prepare') {
        const actor = requireAuth(state, req, 'settlements:write');
        const body = await readJsonBody(req);
        for (const id of body.invoiceIds || []) {
          const inv = (state.invoices || []).find((i) => i.id === id);
          if (inv) enforceRegionAccess(actor, inv.regionCode);
        }
        const settlement = store.mutate((st) => prepareSettlementBatch(st, actor, body));
        sseHub.broadcast('settlement.prepared', { id: settlement.id, batchCode: settlement.batchCode });
        return sendJson(res, 201, { settlement });
      }

      const certSettlementMatch = pathname.match(/^\/api\/settlements\/([^/]+)\/certify$/);
      if (method === 'POST' && certSettlementMatch) {
        const actor = requireAuth(state, req, 'settlements:certify');
        const settlementId = decodeURIComponent(certSettlementMatch[1]);
        const target = (state.settlements || []).find((s) => s.id === settlementId);
        if (target) enforceRegionAccess(actor, target.regionCode);
        const result = store.mutate((st) => certifySettlementBatch(st, actor, settlementId));
        sseHub.broadcast('settlement.certified', { id: result.settlement.id, batchCode: result.settlement.batchCode });
        await dispatchEvent(
          state,
          'settlement.certified',
          { settlementId: result.settlement.id, batchCode: result.settlement.batchCode, certificate: result.certificate.token },
          { allowLocalhost: allowLocalhostWebhooks }
        );
        store.save();
        return sendJson(res, 200, result);
      }

      // Governance Exceptions
      if (method === 'GET' && pathname === '/api/exceptions') {
        const actor = requireAuth(state, req, 'exceptions:read');
        const items = (state.exceptions || []).filter((e) => canAccessRegion(actor, e.regionCode));
        return sendJson(res, 200, { exceptions: items });
      }

      if (method === 'POST' && pathname === '/api/exceptions') {
        const actor = requireAuth(state, req, 'exceptions:write');
        const body = await readJsonBody(req);
        const inv = (state.invoices || []).find((i) => i.id === body.invoiceId);
        if (inv) enforceRegionAccess(actor, inv.regionCode);
        const waiver = store.mutate((st) => createExceptionWaiver(st, actor, body));
        return sendJson(res, 201, { waiver });
      }

      const approveExMatch = pathname.match(/^\/api\/exceptions\/([^/]+)\/approve$/);
      if (method === 'POST' && approveExMatch) {
        const actor = requireAuth(state, req, 'exceptions:approve');
        const waiverId = decodeURIComponent(approveExMatch[1]);
        const target = (state.exceptions || []).find((e) => e.id === waiverId);
        if (target) enforceRegionAccess(actor, target.regionCode);
        const result = store.mutate((st) => approveExceptionWaiver(st, actor, waiverId));
        return sendJson(res, 200, result);
      }

      const revokeExMatch = pathname.match(/^\/api\/exceptions\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokeExMatch) {
        const actor = requireAuth(state, req, 'exceptions:approve');
        const waiverId = decodeURIComponent(revokeExMatch[1]);
        const target = (state.exceptions || []).find((e) => e.id === waiverId);
        if (target) enforceRegionAccess(actor, target.regionCode);
        const body = await readJsonBody(req);
        const waiver = store.mutate((st) => revokeExceptionWaiver(st, actor, waiverId, body.reason));
        return sendJson(res, 200, { waiver });
      }

      // ERP AP Release Gate & Radar & Freeze
      if (method === 'GET' && pathname === '/api/gate/ap-release') {
        const actor = requireAuth(state, req, 'invoices:read');
        const invoiceId = urlObj.searchParams.get('invoiceId') || undefined;
        const invoiceNumber = urlObj.searchParams.get('invoiceNumber') || undefined;
        const gate = evaluateApReleaseGate(state, { invoiceId, invoiceNumber });
        if (gate.found) enforceRegionAccess(actor, gate.regionCode);
        return sendJson(res, 200, gate);
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(state, req, 'radar:run');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => runRecoveryRadar(st, actor, { asOfDate: body.asOfDate || '2026-12-06' }));
        sseHub.broadcast('radar.evaluated', { status: result.posture.status, overchargeCents: result.posture.totalOverchargeDetectedCents });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(state, req, 'governance:freeze');
        const body = await readJsonBody(req);
        const gov = store.mutate((st) => setGlobalAuditFreeze(st, actor, Boolean(body.active), body.reason));
        sseHub.broadcast('governance.freeze', gov);
        return sendJson(res, 200, { governance: gov });
      }

      // Journal Entries & Audit Log & JWKS
      if (method === 'GET' && pathname === '/api/journal-entries') {
        const actor = requireAuth(state, req, 'overview:read');
        const items = (state.journalEntries || []).filter((j) => canAccessRegion(actor, j.regionCode));
        return sendJson(res, 200, { journalEntries: items });
      }

      if (method === 'GET' && pathname === '/api/audit-log') {
        const actor = requireAuth(state, req, 'audit:read');
        const logs = (state.auditLog || []).filter((l) => !l.regionCode || canAccessRegion(actor, l.regionCode));
        return sendJson(res, 200, {
          chain: verifyAuditChain(state.auditLog || []),
          entries: logs.slice(-200),
        });
      }

      if (method === 'POST' && pathname === '/api/security/rotate-jwks') {
        const actor = requireAuth(state, req, 'keys:rotate');
        const jwks = store.mutate((st) => rotateSigningKeys(st, actor));
        return sendJson(res, 200, jwks);
      }

      if (method === 'POST' && pathname === '/api/security/verify-cert') {
        requireAuth(state, req, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, verifyCertificateWithJwks(body.token, getJwks(state), body.expectedPrefix || null));
      }

      // 7-Year AES-256-GCM AAD BOL/POD Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(state, req, 'vault:read');
        const docs = (state.vault?.documents || [])
          .filter((d) => canAccessRegion(actor, d.regionCode))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, {
          activeKekId: state.vault?.activeKekId || null,
          kekCount: (state.vault?.keks || []).length,
          documents: docs,
        });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(state, req, 'vault:write');
        const body = await readJsonBody(req);
        const rc = (state.rateCards || []).find((r) => r.id === body.carrierId);
        const resolvedRegion = body.regionCode || rc?.regionCode || 'US_WEST';
        enforceRegionAccess(actor, resolvedRegion);
        const meta = store.mutate((st) => storeVaultDocument(st, actor, { ...body, regionCode: resolvedRegion }));
        return sendJson(res, 201, { document: meta });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(state, req, 'vault:rotate');
        const result = store.mutate((st) => rotateVaultKek(st, actor));
        return sendJson(res, 200, result);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        const actor = requireAuth(state, req, 'vault:decrypt');
        const docId = decodeURIComponent(vaultDecryptMatch[1]);
        const target = (state.vault?.documents || []).find((d) => d.id === docId);
        if (target) enforceRegionAccess(actor, target.regionCode);
        const result = store.mutate((st) => decryptVaultDocument(st, actor, docId));
        return sendJson(res, 200, result);
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(state, req, 'vault:hold');
        const docId = decodeURIComponent(vaultHoldMatch[1]);
        const target = (state.vault?.documents || []).find((d) => d.id === docId);
        if (target) enforceRegionAccess(actor, target.regionCode);
        const body = await readJsonBody(req);
        const meta = store.mutate((st) => setLegalHold(st, actor, docId, Boolean(body.enabled), body.reason));
        return sendJson(res, 200, { document: meta });
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(state, req, 'vault:shred');
        const docId = decodeURIComponent(vaultShredMatch[1]);
        const target = (state.vault?.documents || []).find((d) => d.id === docId);
        if (target) enforceRegionAccess(actor, target.regionCode);
        const body = await readJsonBody(req);
        const meta = store.mutate((st) => shredVaultDocument(st, actor, docId, body.reason));
        return sendJson(res, 200, { document: meta });
      }

      // Carrier Dispute Portal (Admin Management + Zero-Leakage Scoped Carrier Access)
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(state, req, 'portal:admin');
        const invites = (state.portalInvites || [])
          .filter((inv) => canAccessRegion(actor, inv.regionCode))
          .map((inv) => ({
            id: inv.id,
            carrierId: inv.carrierId,
            scac: inv.scac,
            carrierName: inv.carrierName,
            regionCode: inv.regionCode,
            contactEmail: inv.contactEmail,
            active: inv.active,
            createdAt: inv.createdAt,
          }));
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(state, req, 'portal:admin');
        const body = await readJsonBody(req);
        const rc = (state.rateCards || []).find((r) => r.id === body.carrierId);
        if (!rc) {
          return sendJson(res, 404, { error: 'RATE_CARD_NOT_FOUND', message: 'Carrier rate card not found' });
        }
        enforceRegionAccess(actor, rc.regionCode);
        const pin = String(body.pin || Math.floor(100000 + Math.random() * 900000));
        const invite = store.mutate((st) => {
          if (!Array.isArray(st.portalInvites)) st.portalInvites = [];
          const rec = {
            id: body.id || randomId('inv'),
            carrierId: rc.id,
            scac: rc.scac,
            carrierName: rc.carrierName,
            regionCode: rc.regionCode,
            contactEmail: String(body.contactEmail || `billing@${rc.scac.toLowerCase()}.example`).trim(),
            pinHash: hashPin(pin),
            active: true,
            createdBy: actor.email,
            createdAt: new Date().toISOString(),
          };
          st.portalInvites.push(rec);
          appendAudit(st, {
            action: 'portal.invite_created',
            actor,
            regionCode: rc.regionCode,
            targetId: rec.id,
            details: { carrierId: rc.id, scac: rc.scac, contactEmail: rec.contactEmail },
          });
          return rec;
        });
        return sendJson(res, 201, {
          invite: {
            id: invite.id,
            carrierId: invite.carrierId,
            scac: invite.scac,
            carrierName: invite.carrierName,
            contactEmail: invite.contactEmail,
            pin,
          },
        });
      }

      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const inv = (state.portalInvites || []).find((i) => i.id === body.inviteId && i.active);
        if (!inv || !verifyPin(body.pin, inv.pinHash)) {
          return sendJson(res, 401, { error: 'INVALID_PORTAL_CREDENTIALS', message: 'Invalid invite ID or PIN' });
        }
        const issued = store.mutate((st) => {
          const tok = issuePortalToken(st, {
            inviteId: inv.id,
            carrierId: inv.carrierId,
            scac: inv.scac,
            carrierName: inv.carrierName,
            contactEmail: inv.contactEmail,
          });
          appendAudit(st, {
            action: 'portal.carrier_authenticated',
            actor: { email: inv.contactEmail, role: 'CARRIER_PORTAL' },
            regionCode: inv.regionCode,
            targetId: inv.id,
            details: { scac: inv.scac, jti: tok.jti },
          });
          return tok;
        });
        return sendJson(res, 200, {
          token: issued.token,
          jti: issued.jti,
          expiresAt: issued.expiresAt,
          carrier: { id: inv.carrierId, scac: inv.scac, carrierName: inv.carrierName },
        });
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        const actor = requireAuth(state, req, 'portal:admin');
        const body = await readJsonBody(req);
        if (!body.jti) return sendJson(res, 400, { error: 'MISSING_JTI', message: 'jti is required' });
        store.mutate((st) => {
          ensureSigningKeys(st);
          if (!st.security.revokedPortalJtis.includes(body.jti)) {
            st.security.revokedPortalJtis.push(body.jti);
          }
          appendAudit(st, {
            action: 'portal.token_revoked',
            actor,
            targetId: body.jti,
            details: { reason: body.reason || 'Admin revocation' },
          });
        });
        return sendJson(res, 200, { revoked: true, jti: body.jti });
      }

      if (method === 'GET' && pathname === '/api/portal/summary') {
        const claims = authenticatePortal(state, req);
        // Zero-leakage: strictly scope ONLY to authenticated carrierId and omit internal rate card margins / other carriers
        const myInvoices = (state.invoices || [])
          .filter((i) => i.carrierId === claims.carrierId && (i.overchargeCents > 0 || i.status === 'BLOCKED_OSRA_INVALID'))
          .map((i) => ({
            id: i.id,
            invoiceNumber: i.invoiceNumber,
            invoiceIssuedDate: i.invoiceIssuedDate,
            proNumber: i.proNumber,
            bolNumber: i.bolNumber,
            trackingNumber: i.trackingNumber,
            billedTotalCents: i.billedTotalCents,
            auditedPayableCents: i.auditedPayableCents,
            overchargeCents: i.overchargeCents,
            status: i.status,
            findings: i.findings,
            carrierResponses: i.carrierResponses || [],
          }));
        const myClaims = (state.claims || [])
          .filter((c) => c.carrierId === claims.carrierId)
          .map((c) => ({
            id: c.id,
            claimNumber: c.claimNumber,
            claimType: c.claimType,
            citation: c.citation,
            proNumber: c.proNumber,
            bolNumber: c.bolNumber,
            filingDeadlineDate: c.filingDeadlineDate,
            claimedAmountCents: c.claimedAmountCents,
            recoveredAmountCents: c.recoveredAmountCents,
            status: c.status,
            reason: c.reason,
            carrierComments: c.carrierComments || [],
          }));
        return sendJson(res, 200, {
          carrier: { id: claims.carrierId, scac: claims.scac, carrierName: claims.carrierName },
          disputedInvoices: myInvoices,
          claims: myClaims,
        });
      }

      if (method === 'POST' && pathname === '/api/portal/respond') {
        const claims = authenticatePortal(state, req);
        const body = await readJsonBody(req);
        const responseType = String(body.responseType || 'CREDIT_MEMO_OFFER').toUpperCase();
        const invoice = body.invoiceId ? (state.invoices || []).find((i) => i.id === body.invoiceId) : null;
        const claim = body.claimId ? (state.claims || []).find((c) => c.id === body.claimId) : null;
        if (!invoice && !claim) {
          return sendJson(res, 404, { error: 'TARGET_NOT_FOUND', message: 'Target invoice or claim not found' });
        }
        // Strict tenant/carrier isolation check (prevent IDOR across carriers!)
        if ((invoice && invoice.carrierId !== claims.carrierId) || (claim && claim.carrierId !== claims.carrierId)) {
          return sendJson(res, 403, { error: 'CARRIER_SCOPE_FORBIDDEN', message: 'Cannot respond to another carrier record' });
        }
        const entry = store.mutate((st) => {
          const rec = {
            id: randomId('crsp'),
            responseType,
            creditMemoRef: body.creditMemoRef ? String(body.creditMemoRef).trim() : null,
            offeredCreditCents: Number(body.offeredCreditCents || 0),
            wiCertificateRef: body.wiCertificateRef ? String(body.wiCertificateRef).trim() : null,
            notes: String(body.notes || '').trim(),
            submittedBy: claims.contactEmail,
            submittedAt: new Date().toISOString(),
          };
          if (invoice) {
            const targetInv = st.invoices.find((i) => i.id === invoice.id);
            if (!Array.isArray(targetInv.carrierResponses)) targetInv.carrierResponses = [];
            targetInv.carrierResponses.push(rec);
          }
          if (claim) {
            const targetClm = st.claims.find((c) => c.id === claim.id);
            if (!Array.isArray(targetClm.carrierComments)) targetClm.carrierComments = [];
            targetClm.carrierComments.push(rec);
          }
          appendAudit(st, {
            action: 'portal.carrier_response_submitted',
            actor: { email: claims.contactEmail, role: 'CARRIER_PORTAL' },
            regionCode: invoice?.regionCode || claim?.regionCode || null,
            targetId: invoice?.id || claim?.id,
            details: { scac: claims.scac, responseType, creditMemoRef: rec.creditMemoRef, offeredCreditCents: rec.offeredCreditCents },
          });
          return rec;
        });
        sseHub.broadcast('portal.carrier_response', { scac: claims.scac, responseType, targetId: invoice?.id || claim?.id });
        return sendJson(res, 201, { response: entry });
      }

      // Webhooks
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
        const webhook = store.mutate((st) =>
          createWebhookEndpoint(st, actor, body, { allowLocalhost: allowLocalhostWebhooks })
        );
        return sendJson(res, 201, { webhook });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(state, req, 'webhooks:write');
        const webhookId = decodeURIComponent(whRotateMatch[1]);
        const webhook = store.mutate((st) => rotateWebhookSecret(st, actor, webhookId));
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

      // Exports (Region-Scoped)
      if (method === 'GET' && pathname === '/api/exports/invoices.csv') {
        const actor = requireAuth(state, req, 'exports:read');
        return sendText(res, 200, exportInvoicesCsv(state, actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="freightforge-invoices.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/claims.csv') {
        const actor = requireAuth(state, req, 'exports:read');
        return sendText(res, 200, exportClaimsCsv(state, actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="freightforge-claims.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/journal-entries.csv') {
        const actor = requireAuth(state, req, 'exports:read');
        return sendText(res, 200, exportJournalEntriesCsv(state, actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="freightforge-journal-entries.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/carrier-scorecard.csv') {
        const actor = requireAuth(state, req, 'exports:read');
        return sendText(res, 200, exportCarrierScorecardCsv(state, actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="freightforge-carrier-scorecard.csv"',
        });
      }

      const dossierMatch = pathname.match(/^\/api\/exports\/claim-dossier\/([^/]+)$/);
      if (method === 'GET' && dossierMatch) {
        const actor = requireAuth(state, req, 'exports:read');
        const claimId = decodeURIComponent(dossierMatch[1]);
        const claim = (state.claims || []).find((c) => c.id === claimId);
        if (!claim) return sendJson(res, 404, { error: 'CLAIM_NOT_FOUND', message: 'Claim not found' });
        enforceRegionAccess(actor, claim.regionCode);
        return sendText(res, 200, exportClaimDossierText(state, claim), 'text/plain; charset=utf-8');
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
  const port = Number(process.env.PORT || 3085);
  const host = process.env.HOST || '127.0.0.1';
  const server = createAppServer();
  server.listen(port, host, () => {
    console.log(`FreightForge listening on http://${host}:${port}`);
  });
}

module.exports = { createAppServer };
