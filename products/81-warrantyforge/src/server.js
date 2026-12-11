'use strict';

const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const {
  randomId,
  assertNoPrototypePollution,
  hasPermission,
  canAccessRegion,
  resolveRegionForCountry,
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
  actorLabel,
} = require('./security');
const {
  lintPolicy,
  createPolicy,
  publishPolicy,
  registerSerial,
  transferSerialOwnership,
  updateSerialStatus,
  evaluateEntitlement,
  computeLotHealth,
} = require('./policy-engine');
const {
  submitClaim,
  inspectClaim,
  clearFraudHold,
  certifyClaim,
  createVendorRecovery,
  certifyVendorRecovery,
  computeRmaMetrics,
} = require('./rma-engine');
const {
  computeReserveRollForward,
  prepareReservePeriod,
  certifyAndLockReservePeriod,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  setGlobalFreeze,
  evaluateWarrantyGate,
  runPostureRadar,
} = require('./reserve-engine');
const {
  ensureVaultState,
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
  exportClaimsCsv,
  exportReserveJeCsv,
  exportSerialsCsv,
  exportAuditPackHtml,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const STATIC_FILES = {
  '/': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/index.html': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/portal': { file: 'portal.html', type: 'text/html; charset=utf-8' },
  '/portal.html': { file: 'portal.html', type: 'text/html; charset=utf-8' },
  '/styles.css': { file: 'styles.css', type: 'text/css; charset=utf-8' },
  '/app.js': { file: 'app.js', type: 'application/javascript; charset=utf-8' },
  '/portal.js': { file: 'portal.js', type: 'application/javascript; charset=utf-8' },
  '/widget.js': { file: 'widget.js', type: 'application/javascript; charset=utf-8' },
};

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
      } catch (e) {
        if (e.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(e);
        const err = new Error('Invalid JSON payload');
        err.status = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, securityHeaders({ 'Content-Type': 'application/json; charset=utf-8', ...extraHeaders }));
  res.end(body);
}

function sendText(res, status, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  res.writeHead(status, securityHeaders({ 'Content-Type': contentType, ...extraHeaders }));
  res.end(text);
}

function createServer(options = {}) {
  const dataFile = options.dataFile === undefined
    ? path.join(__dirname, '..', 'data', 'warrantyforge-state.json')
    : options.dataFile;
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks || process.env.ALLOW_LOCALHOST_WEBHOOKS === 'true');
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  let httpRequestsTotal = 0;

  function authenticateStaff(req, state) {
    const key =
      req.headers['x-api-key'] ||
      (String(req.headers.authorization || '').startsWith('Bearer ')
        ? String(req.headers.authorization).slice(7).trim()
        : '');
    if (!key) return null;
    return state.apiKeys[key] || null;
  }

  function requireStaff(req, state, permission) {
    const actor = authenticateStaff(req, state);
    if (!actor) {
      const err = new Error('Authentication required (X-API-Key)');
      err.status = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    if (permission && !hasPermission(actor, permission)) {
      const err = new Error(`Role ${actor.role} lacks permission ${permission}`);
      err.status = 403;
      err.code = 'FORBIDDEN';
      throw err;
    }
    return actor;
  }

  function requirePortalAuth(req, state) {
    const auth = String(req.headers.authorization || '');
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : String(req.headers['x-portal-token'] || '');
    const verified = verifyPortalToken(state, token);
    if (!verified.valid) {
      const err = new Error(`Customer RMA Portal token invalid: ${verified.code}`);
      err.status = 401;
      err.code = verified.code;
      throw err;
    }
    return verified.payload;
  }

  function filterCustomersByScope(actor, customers) {
    return (customers || []).filter((c) => canAccessRegion(actor, c.country, c.region));
  }

  function filterSerialsByScope(actor, serials) {
    return (serials || []).filter((s) => canAccessRegion(actor, s.country, s.region));
  }

  function filterClaimsByScope(actor, claims) {
    return (claims || []).filter((c) => canAccessRegion(actor, c.claimCountry, c.claimRegion));
  }

  async function emitAndWebhook(state, eventName, payload) {
    sseHub.broadcast(eventName, payload);
    const deliveries = await dispatchEvent(state, eventName, payload, { allowLocalhost: allowLocalhostWebhooks });
    if (deliveries.length > 0) store.persist();
    return deliveries;
  }

  const server = http.createServer(async (req, res) => {
    httpRequestsTotal++;
    const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = parsedUrl.pathname;
    const method = req.method.toUpperCase();
    const state = store.getState();

    try {
      // Static assets
      if (method === 'GET' && STATIC_FILES[pathname]) {
        const entry = STATIC_FILES[pathname];
        const fullPath = path.join(PUBLIC_DIR, entry.file);
        if (fs.existsSync(fullPath)) {
          const content = fs.readFileSync(fullPath, 'utf8');
          const extra = pathname === '/widget.js' ? { 'Access-Control-Allow-Origin': '*' } : {};
          return sendText(res, 200, content, entry.type, extra);
        }
      }

      // Public Health, JWKS, Metrics & Zero-Leakage Widget Posture
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, { ok: true, product: 'WarrantyForge', version: state.version, ts: new Date().toISOString() });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(state), { 'Access-Control-Allow-Origin': '*' });
      }

      if (method === 'GET' && pathname === '/api/widget/posture') {
        const periodKey = parsedUrl.searchParams.get('period') || '2026-Q3';
        const gate = evaluateWarrantyGate(state, periodKey);
        const metrics = computeRmaMetrics(state);
        const latest = state.governance?.latestPosture;
        return sendJson(
          res,
          200,
          {
            product: 'WarrantyForge',
            workspace: state.workspaceName,
            periodKey,
            gateStatus: gate.status,
            grade: latest ? latest.grade : (gate.passed ? 'A' : 'B'),
            score: latest ? latest.score : (gate.passed ? 94 : 74),
            totalRegisteredUnits: (state.serials || []).length,
            certifiedClaims: metrics.certifiedCount,
            ntfRatePct: Number((metrics.ntfRateBps / 100).toFixed(2)),
            asc460ReserveLocked: gate.reserveSummary.locked,
            auditChainVerified: verifyAuditChain(state.auditLog || []).valid,
          },
          { 'Access-Control-Allow-Origin': '*' }
        );
      }

      if (method === 'GET' && pathname === '/metrics') {
        const metrics = computeRmaMetrics(state);
        const rf = computeReserveRollForward(state, '2026-Q3');
        const lots = computeLotHealth(state);
        const lines = [
          '# HELP warrantyforge_http_requests_total Total HTTP requests handled',
          '# TYPE warrantyforge_http_requests_total counter',
          `warrantyforge_http_requests_total ${httpRequestsTotal}`,
          '# HELP warrantyforge_serials_total Registered serialized hardware assets',
          '# TYPE warrantyforge_serials_total gauge',
          `warrantyforge_serials_total ${(state.serials || []).length}`,
          '# HELP warrantyforge_claims_total Total RMA warranty claims',
          '# TYPE warrantyforge_claims_total gauge',
          `warrantyforge_claims_total ${metrics.totalClaims}`,
          '# HELP warrantyforge_claims_fraud_hold Currently quarantined fraud-hold claims',
          '# TYPE warrantyforge_claims_fraud_hold gauge',
          `warrantyforge_claims_fraud_hold ${metrics.fraudHoldCount}`,
          '# HELP warrantyforge_ntf_rate_bps No-Trouble-Found rate in basis points',
          '# TYPE warrantyforge_ntf_rate_bps gauge',
          `warrantyforge_ntf_rate_bps ${metrics.ntfRateBps}`,
          '# HELP warrantyforge_epidemic_lots_total Manufacturing lots exceeding epidemic defect threshold',
          '# TYPE warrantyforge_epidemic_lots_total gauge',
          `warrantyforge_epidemic_lots_total ${lots.filter((l) => l.epidemicAlert).length}`,
          '# HELP warrantyforge_asc460_ending_reserve_cents Gross ASC 460 warranty reserve in cents',
          '# TYPE warrantyforge_asc460_ending_reserve_cents gauge',
          `warrantyforge_asc460_ending_reserve_cents ${rf.endingReserveCents}`,
        ];
        return sendText(res, 200, lines.join('\n') + '\n', 'text/plain; version=0.0.4; charset=utf-8');
      }

      // Live SSE stream (requires valid staff key via header or query token for EventSource)
      if (method === 'GET' && pathname === '/api/events') {
        const queryKey = parsedUrl.searchParams.get('apiKey');
        const actor = authenticateStaff(req, state) || (queryKey ? state.apiKeys[queryKey] : null);
        if (!actor) {
          return sendJson(res, 401, { error: 'Authentication required for SSE', code: 'UNAUTHORIZED' });
        }
        res.writeHead(
          200,
          securityHeaders({
            'Content-Type': 'text/event-stream; charset=utf-8',
            Connection: 'keep-alive',
            'Cache-Control': 'no-cache, no-store',
          })
        );
        sseHub.addClient(res, { actor: actor.id });
        return;
      }

      // External Customer RMA Portal Auth & Narrowed Endpoints
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const invite = (state.portalInvites || []).find((i) => i.id === body.inviteId && i.active);
        if (!invite || !verifyPin(body.pin || '', invite.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid Customer RMA Portal invite or PIN', code: 'INVALID_PORTAL_CREDENTIALS' });
        }
        const issued = issuePortalToken(state, {
          inviteId: invite.id,
          customerId: invite.customerId,
          customerName: invite.customerName,
          contactEmail: invite.contactEmail,
        });
        store.mutate((s) => {
          appendAudit(s, {
            action: 'portal.authenticated',
            actor: invite.contactEmail,
            customerId: invite.customerId,
            targetId: invite.id,
            details: { jti: issued.jti },
          });
        });
        return sendJson(res, 200, {
          token: issued.token,
          jti: issued.jti,
          expiresAt: issued.expiresAt,
          customerId: invite.customerId,
          customerName: invite.customerName,
        });
      }

      if (method === 'GET' && pathname === '/api/portal/summary') {
        const claims = requirePortalAuth(req, state);
        const customer = (state.customers || []).find((c) => c.id === claims.customerId);
        const serials = (state.serials || [])
          .filter((s) => s.customerId === claims.customerId)
          .map((s) => ({
            serialNumber: s.serialNumber,
            sku: s.sku,
            productName: s.productName,
            purchasedAt: s.purchasedAt,
            warrantyExpiryAt: s.warrantyExpiryAt,
            extendedExpiryAt: s.extendedExpiryAt,
            status: s.status,
          }));
        // Zero-Leakage projection: strips internal fraud signals, vendor recovery margins, and other customers' data
        const rmas = (state.claims || [])
          .filter((c) => c.customerId === claims.customerId)
          .map((c) => ({
            id: c.id,
            rmaNumber: c.rmaNumber,
            serialNumber: c.serialNumber,
            sku: c.sku,
            claimDate: c.claimDate,
            failureCode: c.failureCode,
            symptomDescription: c.symptomDescription,
            status: c.status === 'FRAUD_HOLD' ? 'UNDER_VERIFICATION' : c.status,
            disposition: c.disposition,
            netPayoutCents: c.status === 'CERTIFIED' ? c.netPayoutCents : 0,
            certificateToken: c.certificate ? c.certificate.token : null,
          }));
        return sendJson(res, 200, {
          customer: customer ? { id: customer.id, name: customer.name, country: customer.country, region: customer.region } : null,
          serials,
          claims: rmas,
        });
      }

      if (method === 'GET' && pathname === '/api/portal/entitlement') {
        const claims = requirePortalAuth(req, state);
        const sn = String(parsedUrl.searchParams.get('serialNumber') || '').trim().toUpperCase();
        const unit = (state.serials || []).find((s) => s.serialNumber === sn);
        if (!unit) {
          return sendJson(res, 404, { error: 'Serial number not found', code: 'SERIAL_NOT_FOUND' });
        }
        if (unit.customerId !== claims.customerId) {
          return sendJson(res, 403, { error: 'Serial belongs to another customer account', code: 'PORTAL_CUSTOMER_ISOLATION' });
        }
        const ent = evaluateEntitlement(state, sn);
        return sendJson(res, 200, {
          serialNumber: ent.serialNumber,
          eligible: ent.eligible,
          coverageTier: ent.coverageTier,
          coverageBps: ent.coverageBps,
          deductibleCents: ent.deductibleCents,
          daysRemaining: ent.daysRemaining,
          warrantyExpiryAt: ent.warrantyExpiryAt,
          extendedExpiryAt: ent.extendedExpiryAt,
          reasons: ent.reasons,
        });
      }

      if (method === 'POST' && pathname === '/api/portal/claims') {
        const claims = requirePortalAuth(req, state);
        const body = await readJsonBody(req);
        const sn = String(body.serialNumber || '').trim().toUpperCase();
        const unit = (state.serials || []).find((s) => s.serialNumber === sn);
        if (unit && unit.customerId !== claims.customerId) {
          return sendJson(res, 403, { error: 'Cannot submit RMA for another customer serial', code: 'PORTAL_CUSTOMER_ISOLATION' });
        }
        const created = store.mutate((s) =>
          submitClaim(
            s,
            { id: `portal:${claims.customerId}`, name: claims.customerName, email: claims.contactEmail },
            { ...body, serialNumber: sn, customerId: claims.customerId },
            { channel: 'CUSTOMER_PORTAL' }
          )
        );
        await emitAndWebhook(state, 'claim.submitted', { claimId: created.id, rmaNumber: created.rmaNumber, serialNumber: created.serialNumber, channel: 'CUSTOMER_PORTAL' });
        return sendJson(res, 201, {
          id: created.id,
          rmaNumber: created.rmaNumber,
          serialNumber: created.serialNumber,
          status: created.status === 'FRAUD_HOLD' ? 'UNDER_VERIFICATION' : created.status,
          eligible: created.entitlement.eligible,
        });
      }

      // ======================== STAFF API ROUTES ========================

      // 1. Overview & Gate
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireStaff(req, state, 'overview:read');
        const periodKey = parsedUrl.searchParams.get('period') || '2026-Q3';
        const scopedSerials = filterSerialsByScope(actor, state.serials);
        const scopedClaims = filterClaimsByScope(actor, state.claims);
        const rmaMetrics = computeRmaMetrics({ ...state, claims: scopedClaims });
        const rollForward = computeReserveRollForward(state, periodKey);
        const gate = evaluateWarrantyGate(state, periodKey);
        const lots = computeLotHealth(state);
        return sendJson(res, 200, {
          workspaceName: state.workspaceName,
          actor: { id: actor.id, name: actor.name, role: actor.role, regionScope: actor.regionScope },
          periodKey,
          counts: {
            customers: filterCustomersByScope(actor, state.customers).length,
            policies: (state.policies || []).length,
            serials: scopedSerials.length,
            claims: scopedClaims.length,
            vendorRecoveries: (state.vendorRecoveries || []).length,
            epidemicLots: lots.filter((l) => l.epidemicAlert).length,
            openWaivers: (state.waivers || []).filter((w) => w.status === 'PENDING').length,
          },
          rmaMetrics,
          reserveSummary: {
            openingReserveCents: rollForward.openingReserveCents,
            currentPeriodProvisionCents: rollForward.currentPeriodProvisionCents,
            settlementsCents: rollForward.settlementsCents,
            changeInEstimateCents: rollForward.changeInEstimateCents,
            endingReserveCents: rollForward.endingReserveCents,
            vendorRecoveryReceivableCents: rollForward.vendorRecoveryReceivableCents,
            netEconomicExposureCents: rollForward.netEconomicExposureCents,
            asc606DeferredSoldCents: rollForward.asc606Extended.deferredSoldCents,
            locked: rollForward.locked,
          },
          gate,
          globalFreeze: state.governance.globalFreeze,
          auditChain: verifyAuditChain(state.auditLog || []),
          latestPosture: state.governance.latestPosture,
        });
      }

      if (method === 'GET' && pathname === '/api/gate') {
        requireStaff(req, state, 'gate:read');
        const periodKey = parsedUrl.searchParams.get('period') || '2026-Q3';
        return sendJson(res, 200, evaluateWarrantyGate(state, periodKey));
      }

      // 2. Customers
      if (method === 'GET' && pathname === '/api/customers') {
        const actor = requireStaff(req, state, 'customer:read');
        return sendJson(res, 200, { customers: filterCustomersByScope(actor, state.customers) });
      }

      if (method === 'POST' && pathname === '/api/customers') {
        const actor = requireStaff(req, state, 'customer:write');
        const body = await readJsonBody(req);
        if (!body.name || !body.country) {
          return sendJson(res, 400, { error: 'name and country are required', code: 'INVALID_CUSTOMER_INPUT' });
        }
        const country = String(body.country).toUpperCase();
        const region = String(body.region || resolveRegionForCountry(country)).toUpperCase();
        const customer = store.mutate((s) => {
          const rec = {
            id: body.id || randomId('cust'),
            name: String(body.name).trim(),
            country,
            region,
            contactEmail: String(body.contactEmail || '').trim(),
            tier: String(body.tier || 'B2B_STANDARD').toUpperCase(),
            createdAt: new Date().toISOString(),
          };
          s.customers.push(rec);
          appendAudit(s, { action: 'customer.created', actor, customerId: rec.id, targetId: rec.id, details: { country, region } });
          return rec;
        });
        return sendJson(res, 201, customer);
      }

      // 3. Policies & Magnuson-Moss/EU Linter
      if (method === 'GET' && pathname === '/api/policies') {
        requireStaff(req, state, 'policy:read');
        return sendJson(res, 200, { policies: state.policies || [] });
      }

      if (method === 'POST' && pathname === '/api/policies') {
        const actor = requireStaff(req, state, 'policy:write');
        const body = await readJsonBody(req);
        const created = store.mutate((s) => createPolicy(s, actor, body));
        await emitAndWebhook(state, 'policy.created', { policyId: created.id, skuPrefix: created.skuPrefix, status: created.status });
        return sendJson(res, 201, created);
      }

      if (method === 'POST' && pathname === '/api/policies/lint') {
        requireStaff(req, state, 'policy:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, lintPolicy(body));
      }

      const publishPolMatch = pathname.match(/^\/api\/policies\/([^/]+)\/publish$/);
      if (method === 'POST' && publishPolMatch) {
        const actor = requireStaff(req, state, 'policy:publish');
        const updated = store.mutate((s) => publishPolicy(s, actor, decodeURIComponent(publishPolMatch[1])));
        await emitAndWebhook(state, 'policy.published', { policyId: updated.id, skuPrefix: updated.skuPrefix });
        return sendJson(res, 200, updated);
      }

      // 4. Serialized Assets, Entitlement & Lot Health
      if (method === 'GET' && pathname === '/api/serials') {
        const actor = requireStaff(req, state, 'serial:read');
        return sendJson(res, 200, { serials: filterSerialsByScope(actor, state.serials), lots: computeLotHealth(state) });
      }

      if (method === 'POST' && pathname === '/api/serials') {
        const actor = requireStaff(req, state, 'serial:write');
        const body = await readJsonBody(req);
        const cust = (state.customers || []).find((c) => c.id === body.customerId);
        if (cust && !canAccessRegion(actor, body.country || cust.country, body.region || cust.region)) {
          return sendJson(res, 403, { error: 'Cannot register serial outside your regional scope', code: 'REGION_SCOPE_FORBIDDEN' });
        }
        const unit = store.mutate((s) => registerSerial(s, actor, body));
        await emitAndWebhook(state, 'serial.registered', { serialNumber: unit.serialNumber, sku: unit.sku, lotCode: unit.lotCode });
        return sendJson(res, 201, unit);
      }

      if (method === 'GET' && pathname === '/api/lots') {
        requireStaff(req, state, 'serial:read');
        return sendJson(res, 200, { lots: computeLotHealth(state) });
      }

      const entMatch = pathname.match(/^\/api\/serials\/([^/]+)\/entitlement$/);
      if (method === 'GET' && entMatch) {
        const actor = requireStaff(req, state, 'serial:read');
        const sn = decodeURIComponent(entMatch[1]).toUpperCase();
        const unit = (state.serials || []).find((s) => s.serialNumber === sn);
        if (unit && !canAccessRegion(actor, unit.country, unit.region)) {
          return sendJson(res, 403, { error: 'Serial outside regional scope', code: 'REGION_SCOPE_FORBIDDEN' });
        }
        const claimDate = parsedUrl.searchParams.get('claimDate') || undefined;
        const claimCountry = parsedUrl.searchParams.get('claimCountry') || undefined;
        return sendJson(res, 200, evaluateEntitlement(state, sn, { claimDate, claimCountry }));
      }

      const transferMatch = pathname.match(/^\/api\/serials\/([^/]+)\/transfer$/);
      if (method === 'POST' && transferMatch) {
        const actor = requireStaff(req, state, 'serial:write');
        const body = await readJsonBody(req);
        const updated = store.mutate((s) => transferSerialOwnership(s, actor, decodeURIComponent(transferMatch[1]), body.newCustomerId));
        return sendJson(res, 200, updated);
      }

      const statusMatch = pathname.match(/^\/api\/serials\/([^/]+)\/status$/);
      if (method === 'POST' && statusMatch) {
        const actor = requireStaff(req, state, 'serial:write');
        const body = await readJsonBody(req);
        const updated = store.mutate((s) => updateSerialStatus(s, actor, decodeURIComponent(statusMatch[1]), body.status, body.reason));
        return sendJson(res, 200, updated);
      }

      // 5. RMA Claims, Fraud Guard, Inspection & Dual-Control WFCL1 Certification
      if (method === 'GET' && pathname === '/api/claims') {
        const actor = requireStaff(req, state, 'claim:read');
        const scoped = filterClaimsByScope(actor, state.claims);
        return sendJson(res, 200, { claims: scoped, metrics: computeRmaMetrics({ ...state, claims: scoped }) });
      }

      if (method === 'POST' && pathname === '/api/claims') {
        const actor = requireStaff(req, state, 'claim:write');
        const body = await readJsonBody(req);
        const sn = String(body.serialNumber || '').trim().toUpperCase();
        const unit = (state.serials || []).find((s) => s.serialNumber === sn);
        const country = body.claimCountry || (unit ? unit.country : 'US');
        if (!canAccessRegion(actor, country, body.claimRegion || (unit ? unit.region : null))) {
          return sendJson(res, 403, { error: 'Cannot submit claim outside regional scope', code: 'REGION_SCOPE_FORBIDDEN' });
        }
        const created = store.mutate((s) => submitClaim(s, actor, body));
        await emitAndWebhook(state, 'claim.submitted', { claimId: created.id, rmaNumber: created.rmaNumber, status: created.status, fraudScore: created.fraud.score });
        return sendJson(res, 201, created);
      }

      const inspectMatch = pathname.match(/^\/api\/claims\/([^/]+)\/inspect$/);
      if (method === 'POST' && inspectMatch) {
        const actor = requireStaff(req, state, 'claim:inspect');
        const cid = decodeURIComponent(inspectMatch[1]);
        const target = (state.claims || []).find((c) => c.id === cid);
        if (target && !canAccessRegion(actor, target.claimCountry, target.claimRegion)) {
          return sendJson(res, 403, { error: 'Claim outside regional scope', code: 'REGION_SCOPE_FORBIDDEN' });
        }
        const body = await readJsonBody(req);
        const updated = store.mutate((s) => inspectClaim(s, actor, cid, body));
        await emitAndWebhook(state, 'claim.inspected', { claimId: updated.id, disposition: updated.disposition, ntfFound: updated.inspection.ntfFound });
        return sendJson(res, 200, updated);
      }

      const clearFraudMatch = pathname.match(/^\/api\/claims\/([^/]+)\/clear-fraud$/);
      if (method === 'POST' && clearFraudMatch) {
        const actor = requireStaff(req, state, 'claim:certify');
        const body = await readJsonBody(req);
        const updated = store.mutate((s) => clearFraudHold(s, actor, decodeURIComponent(clearFraudMatch[1]), body.notes));
        await emitAndWebhook(state, 'claim.fraud_cleared', { claimId: updated.id, status: updated.status });
        return sendJson(res, 200, updated);
      }

      const certClaimMatch = pathname.match(/^\/api\/claims\/([^/]+)\/certify$/);
      if (method === 'POST' && certClaimMatch) {
        const actor = requireStaff(req, state, 'claim:certify');
        const body = await readJsonBody(req);
        const updated = store.mutate((s) => certifyClaim(s, actor, decodeURIComponent(certClaimMatch[1]), body));
        await emitAndWebhook(state, 'claim.certified', { claimId: updated.id, rmaNumber: updated.rmaNumber, netPayoutCents: updated.netPayoutCents, kid: updated.certificate.kid });
        return sendJson(res, 200, updated);
      }

      // 6. Supplier Vendor Recovery (WFVR1)
      if (method === 'GET' && pathname === '/api/recoveries') {
        requireStaff(req, state, 'recovery:read');
        return sendJson(res, 200, { recoveries: state.vendorRecoveries || [] });
      }

      if (method === 'POST' && pathname === '/api/recoveries') {
        const actor = requireStaff(req, state, 'recovery:write');
        const body = await readJsonBody(req);
        const memo = store.mutate((s) => createVendorRecovery(s, actor, body));
        await emitAndWebhook(state, 'recovery.created', { recoveryId: memo.id, totalRecoveryCents: memo.totalRecoveryCents });
        return sendJson(res, 201, memo);
      }

      const certRecMatch = pathname.match(/^\/api\/recoveries\/([^/]+)\/certify$/);
      if (method === 'POST' && certRecMatch) {
        const actor = requireStaff(req, state, 'recovery:certify');
        const memo = store.mutate((s) => certifyVendorRecovery(s, actor, decodeURIComponent(certRecMatch[1])));
        await emitAndWebhook(state, 'recovery.certified', { recoveryId: memo.id, debitMemoNumber: memo.debitMemoNumber, totalRecoveryCents: memo.totalRecoveryCents });
        return sendJson(res, 200, memo);
      }

      // 7. ASC 460 Reserve Roll-Forward, ASC 606 Separation & Period Close (WFRS1)
      if (method === 'GET' && pathname === '/api/reserves') {
        requireStaff(req, state, 'reserve:read');
        const periodKey = parsedUrl.searchParams.get('period') || '2026-Q3';
        const live = computeReserveRollForward(state, periodKey);
        return sendJson(res, 200, { periodKey, rollForward: live, periods: state.reservePeriods || [] });
      }

      if (method === 'POST' && pathname === '/api/reserves/prepare') {
        const actor = requireStaff(req, state, 'reserve:write');
        const body = await readJsonBody(req);
        const periodKey = body.periodKey || '2026-Q3';
        const rec = store.mutate((s) => prepareReservePeriod(s, actor, periodKey, body));
        await emitAndWebhook(state, 'reserve.prepared', { periodKey: rec.periodKey, endingReserveCents: rec.endingReserveCents });
        return sendJson(res, 200, rec);
      }

      const certResMatch = pathname.match(/^\/api\/reserves\/([^/]+)\/certify$/);
      if (method === 'POST' && certResMatch) {
        const actor = requireStaff(req, state, 'reserve:certify');
        const periodKey = decodeURIComponent(certResMatch[1]);
        const body = await readJsonBody(req);
        const rec = store.mutate((s) => certifyAndLockReservePeriod(s, actor, periodKey, body));
        await emitAndWebhook(state, 'reserve.certified', { periodKey: rec.periodKey, endingReserveCents: rec.endingReserveCents, kid: rec.certificate.kid });
        return sendJson(res, 200, rec);
      }

      // 8. Waivers (WFWA1), Global Freeze & Posture Radar (WFPS1)
      if (method === 'GET' && pathname === '/api/waivers') {
        requireStaff(req, state, 'waiver:read');
        return sendJson(res, 200, { waivers: state.waivers || [] });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireStaff(req, state, 'waiver:write');
        const body = await readJsonBody(req);
        const w = store.mutate((s) => requestWaiver(s, actor, body));
        return sendJson(res, 201, w);
      }

      const appWaivMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && appWaivMatch) {
        const actor = requireStaff(req, state, 'waiver:approve');
        const w = store.mutate((s) => approveWaiver(s, actor, decodeURIComponent(appWaivMatch[1])));
        await emitAndWebhook(state, 'waiver.approved', { waiverId: w.id, waiverType: w.waiverType });
        return sendJson(res, 200, w);
      }

      const revWaivMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && revWaivMatch) {
        const actor = requireStaff(req, state, 'waiver:approve');
        const body = await readJsonBody(req);
        const w = store.mutate((s) => revokeWaiver(s, actor, decodeURIComponent(revWaivMatch[1]), body.reason));
        return sendJson(res, 200, w);
      }

      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireStaff(req, state, 'freeze:manage');
        const body = await readJsonBody(req);
        const fr = store.mutate((s) => setGlobalFreeze(s, actor, body.active, body.reason));
        await emitAndWebhook(state, 'governance.freeze_updated', fr);
        return sendJson(res, 200, fr);
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireStaff(req, state, 'radar:run');
        const body = await readJsonBody(req);
        const posture = store.mutate((s) => runPostureRadar(s, actor, body));
        await emitAndWebhook(state, 'radar.completed', { periodKey: posture.periodKey, score: posture.score, grade: posture.grade, gateStatus: posture.gate.status });
        return sendJson(res, 200, posture);
      }

      // 9. AES-256-GCM AAD Evidence Vault
      if (method === 'GET' && pathname === '/api/vault/documents') {
        requireStaff(req, state, 'vault:read');
        const vault = ensureVaultState(state);
        return sendJson(res, 200, {
          activeKekId: vault.activeKekId,
          documents: vault.documents.map((d) => sanitizeVaultMeta(d)),
        });
      }

      if (method === 'POST' && pathname === '/api/vault/documents') {
        const actor = requireStaff(req, state, 'vault:write');
        const body = await readJsonBody(req);
        const doc = store.mutate((s) => storeVaultDocument(s, actor, body));
        return sendJson(res, 201, doc);
      }

      const decDocMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/decrypt$/);
      if (method === 'GET' && decDocMatch) {
        const actor = requireStaff(req, state, 'vault:decrypt');
        const doc = store.mutate((s) => decryptVaultDocument(s, actor, decodeURIComponent(decDocMatch[1])));
        return sendJson(res, 200, doc);
      }

      const holdDocMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && holdDocMatch) {
        const actor = requireStaff(req, state, 'vault:legal_hold');
        const body = await readJsonBody(req);
        const doc = store.mutate((s) => setLegalHold(s, actor, decodeURIComponent(holdDocMatch[1]), body.legalHold, body.reason));
        return sendJson(res, 200, doc);
      }

      const shredDocMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/shred$/);
      if (method === 'POST' && shredDocMatch) {
        const actor = requireStaff(req, state, 'vault:legal_hold');
        const doc = store.mutate((s) => shredVaultDocument(s, actor, decodeURIComponent(shredDocMatch[1])));
        return sendJson(res, 200, doc);
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireStaff(req, state, 'vault:legal_hold');
        const result = store.mutate((s) => rotateVaultKek(s, actor));
        return sendJson(res, 200, result);
      }

      // 10. Portal Invite Management (Admin/Director)
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requireStaff(req, state, 'portal:manage');
        const sanitized = (state.portalInvites || []).map((i) => ({
          id: i.id,
          customerId: i.customerId,
          customerName: i.customerName,
          contactEmail: i.contactEmail,
          active: i.active,
          createdBy: i.createdBy,
          createdAt: i.createdAt,
        }));
        return sendJson(res, 200, { invites: sanitized, revokedJtisCount: (state.security?.revokedPortalJtis || []).length });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireStaff(req, state, 'portal:manage');
        const body = await readJsonBody(req);
        const cust = (state.customers || []).find((c) => c.id === body.customerId);
        if (!cust) {
          return sendJson(res, 404, { error: 'Customer not found', code: 'CUSTOMER_NOT_FOUND' });
        }
        const pin = String(body.pin || Math.floor(100000 + Math.random() * 900000));
        if (pin.length < 6) {
          return sendJson(res, 400, { error: 'PIN must be at least 6 characters', code: 'WEAK_PORTAL_PIN' });
        }
        const invite = store.mutate((s) => {
          const rec = {
            id: body.id || randomId('inv'),
            customerId: cust.id,
            customerName: cust.name,
            contactEmail: String(body.contactEmail || cust.contactEmail || 'customer@example.com'),
            pinHash: hashPin(pin),
            active: true,
            createdBy: actorLabel(actor),
            createdAt: new Date().toISOString(),
          };
          s.portalInvites.push(rec);
          appendAudit(s, { action: 'portal.invite_created', actor, customerId: cust.id, targetId: rec.id, details: { contactEmail: rec.contactEmail } });
          return rec;
        });
        return sendJson(res, 201, {
          id: invite.id,
          customerId: invite.customerId,
          customerName: invite.customerName,
          contactEmail: invite.contactEmail,
          pin,
          active: invite.active,
        });
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        const actor = requireStaff(req, state, 'portal:manage');
        const body = await readJsonBody(req);
        if (!body.jti) {
          return sendJson(res, 400, { error: 'jti is required to revoke portal token', code: 'MISSING_JTI' });
        }
        store.mutate((s) => {
          if (!s.security.revokedPortalJtis.includes(body.jti)) {
            s.security.revokedPortalJtis.push(body.jti);
          }
          appendAudit(s, { action: 'portal.token_revoked', actor, targetId: body.jti, details: { reason: body.reason || 'Revoked by admin' } });
        });
        return sendJson(res, 200, { revoked: true, jti: body.jti });
      }

      // 11. Security, Keys, Certificates, Audit & Webhooks
      if (method === 'POST' && pathname === '/api/security/rotate-keys') {
        const actor = requireStaff(req, state, '*');
        const rotated = store.mutate((s) => rotateSigningKeys(s, actor));
        return sendJson(res, 200, rotated);
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const result = verifyCertificateWithJwks(body.token, getJwks(state), body.expectedPrefix || null);
        return sendJson(res, 200, result);
      }

      if (method === 'GET' && pathname === '/api/audit') {
        requireStaff(req, state, 'audit:read');
        return sendJson(res, 200, {
          chain: verifyAuditChain(state.auditLog || []),
          entries: (state.auditLog || []).slice(-100).reverse(),
        });
      }

      if (method === 'GET' && pathname === '/api/webhooks') {
        requireStaff(req, state, 'webhook:read');
        return sendJson(res, 200, {
          webhooks: state.webhooks || [],
          deliveries: (state.webhookDeliveries || []).slice(0, 50),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireStaff(req, state, 'webhook:write');
        const body = await readJsonBody(req);
        const ep = store.mutate((s) => createWebhookEndpoint(s, actor, body, { allowLocalhost: allowLocalhostWebhooks }));
        return sendJson(res, 201, ep);
      }

      const rotWhMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && rotWhMatch) {
        const actor = requireStaff(req, state, 'webhook:write');
        const ep = store.mutate((s) => rotateWebhookSecret(s, actor, decodeURIComponent(rotWhMatch[1])));
        return sendJson(res, 200, ep);
      }

      const replayWhMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && replayWhMatch) {
        const actor = requireStaff(req, state, 'webhook:write');
        const delivery = await replayDelivery(state, actor, decodeURIComponent(replayWhMatch[1]), { allowLocalhost: allowLocalhostWebhooks });
        store.persist();
        return sendJson(res, 200, delivery);
      }

      // 12. Exporters (Raw UTF-8 BOM CSVs + XSS-Safe A4 Audit Pack HTML)
      if (method === 'GET' && pathname === '/api/exports/claims.csv') {
        requireStaff(req, state, 'export:read');
        const csv = exportClaimsCsv(state);
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="warrantyforge-claims.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/reserve-je.csv') {
        requireStaff(req, state, 'export:read');
        const periodKey = parsedUrl.searchParams.get('period') || '2026-Q3';
        const csv = exportReserveJeCsv(state, periodKey);
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': `attachment; filename="warrantyforge-reserve-je-${periodKey}.csv"`,
        });
      }

      if (method === 'GET' && pathname === '/api/exports/serials.csv') {
        requireStaff(req, state, 'export:read');
        const csv = exportSerialsCsv(state);
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="warrantyforge-serials.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/audit-pack.html') {
        requireStaff(req, state, 'export:read');
        const periodKey = parsedUrl.searchParams.get('period') || '2026-Q3';
        const html = exportAuditPackHtml(state, periodKey);
        return sendText(res, 200, html, 'text/html; charset=utf-8');
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
        details: err.details || undefined,
      });
    }
  });

  server.store = store;
  server.sseHub = sseHub;
  server.on('close', () => {
    sseHub.closeAll();
  });

  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3081);
  const srv = createServer();
  srv.listen(port, () => {
    console.log(`WarrantyForge server listening on http://localhost:${port}`);
  });
}

module.exports = { createServer };
