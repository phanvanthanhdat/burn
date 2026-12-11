'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const {
  getJwks,
  rotateSigningKeys,
  verifyPortalToken,
  assertNoPrototypePollution,
  appendAudit,
  verifyAuditChain,
  randomId,
} = require('./security');
const { validateTaxId, determineTaxTreatment } = require('./taxid-engine');
const {
  evaluateJurisdictionNexus,
  listAllNexusStatuses,
  recordSaleTransaction,
  registerJurisdiction,
  setPhysicalNexus,
} = require('./nexus-engine');
const {
  createExemptionCertificate,
  verifyExemptionCertificate,
  revokeExemptionCertificate,
  listExemptions,
  findActiveExemption,
} = require('./exemption-engine');
const {
  prepareFilingReturn,
  approveAndLockFiling,
  markReturnRemitted,
  listReturns,
} = require('./filing-engine');
const {
  storeVaultArtifact,
  listVaultArtifacts,
  decryptVaultArtifact,
  setLegalHold,
  shredVaultArtifact,
  rotateVaultKek,
} = require('./vault-engine');
const {
  requestWaiver,
  approveWaiver,
  evaluateComplianceGate,
  issuePostureCertificate,
  createCpaPortalInvite,
  sanitizeInvite,
  exchangeCpaPortalPin,
  revokePortalJti,
} = require('./governance-engine');
const { runRadarSweep } = require('./radar-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  dispatchEvent,
  deliverWebhook,
  replayDelivery,
} = require('./webhook-engine');
const {
  exportNexusSummaryCsv,
  exportTransactionsCsv,
  exportAuditPackHtml,
  exportPrometheusMetrics,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const CSP_HEADER =
  "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

function setSecurityHeaders(res) {
  res.setHeader('Content-Security-Policy', CSP_HEADER);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
}

function sendJson(res, status, data) {
  setSecurityHeaders(res);
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendText(res, status, contentType, text, extraHeaders = {}) {
  setSecurityHeaders(res);
  const buf = Buffer.from(text, 'utf8');
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...extraHeaders,
  });
  res.end(buf);
}

function serveStaticFile(res, fileName, contentType) {
  const filePath = path.join(PUBLIC_DIR, fileName);
  if (!fs.existsSync(filePath)) {
    return sendJson(res, 404, { code: 'STATIC_NOT_FOUND', error: `Missing asset: ${fileName}` });
  }
  const content = fs.readFileSync(filePath);
  setSecurityHeaders(res);
  res.writeHead(200, {
    'Content-Type': contentType,
    'Content-Length': content.length,
    'Cache-Control': 'no-cache',
  });
  res.end(content);
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error('Request payload exceeds 1MB limit.');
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
        const parseErr = new Error('Malformed JSON request body.');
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
  const authHeader = req.headers.authorization || '';
  let candidate = headerKey || '';
  if (!candidate && authHeader.toLowerCase().startsWith('bearer ')) {
    candidate = authHeader.slice(7).trim();
  }
  if (!candidate) return null;
  const record = state.apiKeys.find((k) => k.active && k.key === candidate);
  return record || null;
}

function requireRole(actor, allowedRoles) {
  if (!actor) {
    const err = new Error('Authentication required (X-API-Key).');
    err.status = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  if (allowedRoles && !allowedRoles.includes(actor.role)) {
    const err = new Error(`Insufficient permissions for role '${actor.role}'. Required: ${allowedRoles.join(', ')}`);
    err.status = 403;
    err.code = 'FORBIDDEN';
    throw err;
  }
}

function createTaxForgeServer({ storagePath = null, allowLoopbackWebhooks = false } = {}) {
  const store = new AtomicStore(storagePath);
  const loaded = store.load();
  const state = loaded || createInitialState();
  if (!loaded && storagePath) {
    store.save(state);
  }
  const sseHub = new SseHub();

  function persist() {
    store.save(state);
  }

  function buildOverview() {
    const nexusList = listAllNexusStatuses(state);
    const returns = listReturns(state);
    const exemptions = listExemptions(state);
    const gate = evaluateComplianceGate(state);
    const audit = verifyAuditChain(state);

    const unregisteredExceeded = nexusList.filter((n) => n.status === 'THRESHOLD_EXCEEDED_UNREGISTERED');
    const approaching80 = nexusList.filter((n) => n.status === 'APPROACHING_80');
    const registered = nexusList.filter((n) => n.isRegistered);

    return {
      workspace: state.workspace,
      gate,
      kpis: {
        totalTransactions: state.transactions.length,
        grossSalesCents: state.transactions.reduce((s, t) => s + t.amountCents, 0),
        taxCollectedCents: state.transactions.reduce((s, t) => s + t.taxCollectedCents, 0),
        totalExposureCents: nexusList.reduce((s, n) => s + n.totalExposureCents, 0),
        unregisteredExceededCount: unregisteredExceeded.length,
        approaching80Count: approaching80.length,
        registeredCount: registered.length,
        returnsTotal: returns.length,
        returnsRemitted: returns.filter((r) => r.status === 'REMITTED').length,
        returnsLocked: returns.filter((r) => r.status === 'LOCKED_FILED').length,
        returnsOverdue: returns.filter((r) => r.effectiveStatus === 'OVERDUE').length,
        exemptionsActive: exemptions.filter((e) => e.effectiveStatus === 'VERIFIED' || e.effectiveStatus === 'EXPIRING_30D').length,
        exemptionsExpiring: exemptions.filter((e) => e.effectiveStatus === 'EXPIRING_30D' || e.effectiveStatus === 'EXPIRED').length,
        certificatesCount: state.certificates.length,
        auditValid: audit.valid,
      },
      highlightedNexus: nexusList.filter((n) => n.grossSalesCents > 0 || n.isRegistered || n.hasPhysicalNexus),
      seededDemoPortalInviteId: state.seededDemoPortalInviteId || null,
    };
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url, 'http://127.0.0.1');
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // --- Public & Static Routes ---
      if (method === 'GET' && pathname === '/') {
        return serveStaticFile(res, 'index.html', 'text/html; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/portal') {
        return serveStaticFile(res, 'portal.html', 'text/html; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/styles.css') {
        return serveStaticFile(res, 'styles.css', 'text/css; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/app.js') {
        return serveStaticFile(res, 'app.js', 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/portal.js') {
        return serveStaticFile(res, 'portal.js', 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/widget.js') {
        return serveStaticFile(res, 'widget.js', 'application/javascript; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/health') {
        const audit = verifyAuditChain(state);
        return sendJson(res, 200, {
          status: 'ok',
          service: 'taxforge',
          version: state.version,
          auditChainValid: audit.valid,
          auditEntries: audit.totalEntries,
          activeSigningKid: (state.signingKeys.find((k) => k.status === 'active') || {}).kid || null,
          activeKekId: state.vault ? state.vault.activeKekId : null,
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(state));
      }

      if (method === 'GET' && pathname === '/api/public/trust-summary') {
        const ov = buildOverview();
        return sendJson(res, 200, {
          workspaceName: ov.workspace.name,
          gateDecision: ov.gate.decision,
          registeredJurisdictions: ov.kpis.registeredCount,
          filedReturnsCount: ov.kpis.returnsLocked + ov.kpis.returnsRemitted,
          auditChainValid: ov.kpis.auditValid,
          jwksEndpoint: '/.well-known/jwks.json',
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', exportPrometheusMetrics(state));
      }

      // --- Zero-Leakage External CPA Portal Routes (TXCP1 Token) ---
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const authResult = exchangeCpaPortalPin(state, body);
        persist();
        return sendJson(res, 200, authResult);
      }

      if (pathname.startsWith('/api/portal/') && pathname !== '/api/portal/invites' && pathname !== '/api/portal/revoke-jti') {
        const token = req.headers['x-portal-token'] || (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
        const verified = verifyPortalToken(state, token);
        if (!verified.ok) {
          return sendJson(res, verified.status, { code: verified.code, error: 'Portal authentication failed.' });
        }

        if (method === 'GET' && pathname === '/api/portal/summary') {
          const ov = buildOverview();
          return sendJson(res, 200, {
            cpaFirmName: verified.payload.cpaFirmName,
            contactEmail: verified.payload.contactEmail,
            workspaceName: ov.workspace.name,
            gateDecision: ov.gate.decision,
            blockerCount: ov.gate.blockerCount,
            registeredJurisdictions: ov.kpis.registeredCount,
            unregisteredExceededCount: ov.kpis.unregisteredExceededCount,
            totalExposureCents: ov.kpis.totalExposureCents,
            returns: listReturns(state).map((r) => ({
              id: r.id,
              jurisdictionCode: r.jurisdictionCode,
              periodKey: r.periodKey,
              effectiveStatus: r.effectiveStatus,
              grossSalesCents: r.grossSalesCents,
              taxableSalesCents: r.taxableSalesCents,
              taxCollectedCents: r.taxCollectedCents,
              varianceCents: r.varianceCents,
              filingCertId: r.filingCertId,
              dueDate: r.dueDate,
            })),
            nexusHighlights: ov.highlightedNexus.map((n) => ({
              code: n.code,
              name: n.name,
              status: n.status,
              grossSalesCents: n.grossSalesCents,
              effectivePctBps: n.effectivePctBps,
              isRegistered: n.isRegistered,
              totalExposureCents: n.totalExposureCents,
            })),
          });
        }

        if (method === 'GET' && pathname === '/api/portal/returns') {
          return sendJson(res, 200, {
            returns: listReturns(state).map((r) => ({
              id: r.id,
              jurisdictionCode: r.jurisdictionCode,
              periodKey: r.periodKey,
              effectiveStatus: r.effectiveStatus,
              grossSalesCents: r.grossSalesCents,
              taxCollectedCents: r.taxCollectedCents,
              expectedTaxCents: r.expectedTaxCents,
              varianceCents: r.varianceCents,
              filingCertId: r.filingCertId,
              remittanceRef: r.remittanceRef,
            })),
          });
        }

        if (method === 'GET' && pathname === '/api/portal/audit-pack') {
          return sendText(res, 200, 'text/html; charset=utf-8', exportAuditPackHtml(state));
        }

        if (method === 'POST' && pathname === '/api/portal/logout') {
          revokePortalJti(state, verified.payload.jti, `cpa:${verified.payload.contactEmail}`);
          persist();
          return sendJson(res, 200, { revoked: true, jti: verified.payload.jti });
        }

        return sendJson(res, 404, { code: 'PORTAL_ROUTE_NOT_FOUND', error: `Unknown portal route: ${pathname}` });
      }

      // --- Authenticated API Routes ---
      const actor = authenticateApiKey(state, req);

      if (method === 'GET' && pathname === '/api/events') {
        // Support query key for EventSource browsers
        const qKey = urlObj.searchParams.get('apiKey');
        const sseActor = actor || state.apiKeys.find((k) => k.active && k.key === qKey);
        requireRole(sseActor, ['admin', 'reviewer', 'auditor']);
        return sseHub.subscribe(req, res);
      }

      requireRole(actor, ['admin', 'reviewer', 'auditor']);

      if (method === 'GET' && pathname === '/api/overview') {
        return sendJson(res, 200, buildOverview());
      }

      // Tax ID Validation & Calculation
      if (method === 'POST' && pathname === '/api/taxid/validate') {
        const body = await readJsonBody(req);
        const result = validateTaxId(body.type, body.value);
        return sendJson(res, 200, { validation: result });
      }

      if (method === 'POST' && pathname === '/api/tax/calculate') {
        const body = await readJsonBody(req);
        const buyerCountry = String(body.buyerCountry || 'US').toUpperCase();
        const buyerState = String(body.buyerState || '').toUpperCase();
        const jCode =
          buyerCountry === 'US'
            ? `US-${buyerState}`
            : ['AT', 'BE', 'BG', 'CY', 'CZ', 'DE', 'DK', 'EE', 'EL', 'ES', 'FI', 'FR', 'HR', 'HU', 'IE', 'IT', 'LT', 'LU', 'LV', 'MT', 'NL', 'PL', 'PT', 'RO', 'SE', 'SI', 'SK'].includes(buyerCountry)
              ? `EU-${buyerCountry}`
              : buyerCountry;
        const nexus = evaluateJurisdictionNexus(state, jCode);
        const activeEx = body.customerId ? findActiveExemption(state, body.customerId, jCode) : null;
        const calculation = determineTaxTreatment({
          sellerCountry: body.sellerCountry || state.workspace.homeCountry,
          buyerCountry,
          buyerState,
          buyerType: body.buyerType || 'B2B',
          amountCents: body.amountCents || 0,
          taxIdType: body.taxIdType || '',
          taxId: body.taxId || '',
          hasValidExemptionCert: body.hasValidExemptionCert !== undefined ? Boolean(body.hasValidExemptionCert) : Boolean(activeEx),
          exemptionCertId: activeEx ? activeEx.id : null,
          sellerRegisteredInJurisdiction:
            body.sellerRegisteredInJurisdiction !== undefined ? Boolean(body.sellerRegisteredInJurisdiction) : nexus.isRegistered,
        });
        return sendJson(res, 200, { calculation, nexusStatus: nexus });
      }

      // Nexus Routes
      if (method === 'GET' && pathname === '/api/nexus') {
        return sendJson(res, 200, { jurisdictions: listAllNexusStatuses(state) });
      }

      const nexusDetailMatch = pathname.match(/^\/api\/nexus\/([A-Za-z0-9-]+)$/);
      if (method === 'GET' && nexusDetailMatch) {
        return sendJson(res, 200, { jurisdiction: evaluateJurisdictionNexus(state, nexusDetailMatch[1]) });
      }

      const nexusRegMatch = pathname.match(/^\/api\/nexus\/([A-Za-z0-9-]+)\/register$/);
      if (method === 'POST' && nexusRegMatch) {
        requireRole(actor, ['admin', 'reviewer']);
        const body = await readJsonBody(req);
        const jurisdiction = registerJurisdiction(state, nexusRegMatch[1], body, actor);
        persist();
        sseHub.broadcast('nexus.registered', { code: jurisdiction.code, permitNumber: jurisdiction.registration.permitNumber });
        await dispatchEvent(state, 'nexus.registered', { code: jurisdiction.code, status: jurisdiction.status });
        return sendJson(res, 200, { jurisdiction });
      }

      const nexusPhysMatch = pathname.match(/^\/api\/nexus\/([A-Za-z0-9-]+)\/physical$/);
      if (method === 'POST' && nexusPhysMatch) {
        requireRole(actor, ['admin', 'reviewer']);
        const body = await readJsonBody(req);
        const jurisdiction = setPhysicalNexus(state, nexusPhysMatch[1], body, actor);
        persist();
        sseHub.broadcast('nexus.physical_updated', { code: jurisdiction.code, hasPhysicalNexus: jurisdiction.hasPhysicalNexus });
        return sendJson(res, 200, { jurisdiction });
      }

      // Transactions Routes
      if (method === 'GET' && pathname === '/api/transactions') {
        const jFilter = urlObj.searchParams.get('jurisdiction');
        const items = jFilter
          ? state.transactions.filter((t) => t.jurisdictionCode === jFilter.toUpperCase())
          : state.transactions;
        return sendJson(res, 200, { transactions: items });
      }

      if (method === 'POST' && pathname === '/api/transactions') {
        requireRole(actor, ['admin', 'reviewer']);
        const body = await readJsonBody(req);
        const result = recordSaleTransaction(state, body, actor);
        persist();
        sseHub.broadcast('transaction.recorded', {
          id: result.transaction.id,
          jurisdictionCode: result.transaction.jurisdictionCode,
          amountCents: result.transaction.amountCents,
        });
        if (result.nexusCertificate) {
          sseHub.broadcast('nexus.threshold_crossed', {
            code: result.nexusStatus.code,
            certId: result.nexusCertificate.certId,
          });
          await dispatchEvent(state, 'nexus.threshold_crossed', {
            code: result.nexusStatus.code,
            certId: result.nexusCertificate.certId,
            status: result.nexusStatus.status,
          });
        }
        return sendJson(res, result.idempotentReplay ? 200 : 201, result);
      }

      // Exemptions Routes
      if (method === 'GET' && pathname === '/api/exemptions') {
        return sendJson(res, 200, { exemptions: listExemptions(state) });
      }

      if (method === 'POST' && pathname === '/api/exemptions') {
        requireRole(actor, ['admin', 'reviewer']);
        const body = await readJsonBody(req);
        const exemption = createExemptionCertificate(state, body, actor);
        persist();
        sseHub.broadcast('exemption.created', { id: exemption.id, jurisdictionCode: exemption.jurisdictionCode });
        return sendJson(res, 201, { exemption });
      }

      const exVerifyMatch = pathname.match(/^\/api\/exemptions\/([A-Za-z0-9_-]+)\/verify$/);
      if (method === 'POST' && exVerifyMatch) {
        requireRole(actor, ['admin', 'reviewer']);
        const body = await readJsonBody(req);
        const result = verifyExemptionCertificate(state, exVerifyMatch[1], body, actor);
        persist();
        sseHub.broadcast('exemption.verified', { id: result.exemption.id, certId: result.certificate.certId });
        return sendJson(res, 200, result);
      }

      const exRevokeMatch = pathname.match(/^\/api\/exemptions\/([A-Za-z0-9_-]+)\/revoke$/);
      if (method === 'POST' && exRevokeMatch) {
        requireRole(actor, ['admin', 'reviewer']);
        const body = await readJsonBody(req);
        const exemption = revokeExemptionCertificate(state, exRevokeMatch[1], body, actor);
        persist();
        return sendJson(res, 200, { exemption });
      }

      // Filing Returns Routes
      if (method === 'GET' && pathname === '/api/returns') {
        return sendJson(res, 200, { returns: listReturns(state) });
      }

      if (method === 'POST' && pathname === '/api/returns') {
        requireRole(actor, ['admin', 'reviewer']);
        const body = await readJsonBody(req);
        const taxReturn = prepareFilingReturn(state, body, actor);
        persist();
        sseHub.broadcast('return.prepared', { id: taxReturn.id, jurisdictionCode: taxReturn.jurisdictionCode });
        return sendJson(res, 201, { taxReturn });
      }

      const retApproveMatch = pathname.match(/^\/api\/returns\/([A-Za-z0-9_-]+)\/approve$/);
      if (method === 'POST' && retApproveMatch) {
        requireRole(actor, ['admin', 'reviewer']);
        const body = await readJsonBody(req);
        const result = approveAndLockFiling(state, retApproveMatch[1], body, actor);
        persist();
        sseHub.broadcast('return.locked', { id: result.taxReturn.id, certId: result.certificate.certId });
        await dispatchEvent(state, 'return.locked', {
          returnId: result.taxReturn.id,
          certId: result.certificate.certId,
          jurisdictionCode: result.taxReturn.jurisdictionCode,
        });
        return sendJson(res, 200, result);
      }

      const retRemitMatch = pathname.match(/^\/api\/returns\/([A-Za-z0-9_-]+)\/remit$/);
      if (method === 'POST' && retRemitMatch) {
        requireRole(actor, ['admin', 'reviewer']);
        const body = await readJsonBody(req);
        const taxReturn = markReturnRemitted(state, retRemitMatch[1], body, actor);
        persist();
        return sendJson(res, 200, { taxReturn });
      }

      // Waivers, Gate & Radar
      if (method === 'GET' && pathname === '/api/waivers') {
        return sendJson(res, 200, { waivers: state.waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        requireRole(actor, ['admin', 'reviewer']);
        const body = await readJsonBody(req);
        const waiver = requestWaiver(state, body, actor);
        persist();
        return sendJson(res, 201, { waiver });
      }

      const wvrApproveMatch = pathname.match(/^\/api\/waivers\/([A-Za-z0-9_-]+)\/approve$/);
      if (method === 'POST' && wvrApproveMatch) {
        requireRole(actor, ['admin', 'reviewer']);
        const body = await readJsonBody(req);
        const result = approveWaiver(state, wvrApproveMatch[1], body, actor);
        persist();
        sseHub.broadcast('waiver.approved', { id: result.waiver.id, certId: result.certificate.certId });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/gate/evaluate') {
        const body = await readJsonBody(req);
        const gate = evaluateComplianceGate(state, body);
        return sendJson(res, gate.decision === 'ALLOW' ? 200 : 409, gate);
      }

      if (method === 'POST' && pathname === '/api/radar/sweep') {
        requireRole(actor, ['admin', 'reviewer']);
        const report = runRadarSweep(state, actor);
        persist();
        sseHub.broadcast('radar.swept', report.summary);
        return sendJson(res, 200, report);
      }

      // AES-256-GCM AAD Vault Routes
      if (method === 'GET' && pathname === '/api/vault') {
        return sendJson(res, 200, { activeKekId: state.vault.activeKekId, artifacts: listVaultArtifacts(state) });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        requireRole(actor, ['admin', 'reviewer']);
        const body = await readJsonBody(req);
        const artifact = storeVaultArtifact(state, body, actor);
        persist();
        return sendJson(res, 201, { artifact });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        requireRole(actor, ['admin']);
        const result = rotateVaultKek(state, actor);
        persist();
        return sendJson(res, 200, result);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([A-Za-z0-9_-]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        requireRole(actor, ['admin', 'reviewer', 'auditor']);
        const body = await readJsonBody(req);
        const artifact = decryptVaultArtifact(state, vaultDecryptMatch[1], body, actor);
        persist();
        return sendJson(res, 200, { artifact });
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([A-Za-z0-9_-]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        requireRole(actor, ['admin']);
        const body = await readJsonBody(req);
        const artifact = setLegalHold(state, vaultHoldMatch[1], body, actor);
        persist();
        return sendJson(res, 200, { artifact });
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([A-Za-z0-9_-]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        requireRole(actor, ['admin']);
        const body = await readJsonBody(req);
        const artifact = shredVaultArtifact(state, vaultShredMatch[1], body, actor);
        persist();
        return sendJson(res, 200, { artifact });
      }

      // Certificates & JWKS
      if (method === 'GET' && pathname === '/api/certificates') {
        return sendJson(res, 200, { certificates: state.certificates });
      }

      if (method === 'POST' && pathname === '/api/certificates/posture') {
        requireRole(actor, ['admin', 'reviewer']);
        const certificate = issuePostureCertificate(state, actor);
        persist();
        return sendJson(res, 201, { certificate });
      }

      const certGetMatch = pathname.match(/^\/api\/certificates\/([A-Za-z0-9_-]+)$/);
      if (method === 'GET' && certGetMatch) {
        const cert = state.certificates.find((c) => c.certId === certGetMatch[1]);
        if (!cert) return sendJson(res, 404, { code: 'CERT_NOT_FOUND', error: 'Certificate not found.' });
        return sendJson(res, 200, { certificate: cert });
      }

      if (method === 'POST' && pathname === '/api/jwks/rotate') {
        requireRole(actor, ['admin']);
        const nextKey = rotateSigningKeys(state);
        appendAudit(state, {
          actor,
          action: 'JWKS_SIGNING_KEY_ROTATED',
          resourceType: 'jwks',
          resourceId: nextKey.kid,
          details: { activeKid: nextKey.kid, totalKeys: state.signingKeys.length },
        });
        persist();
        return sendJson(res, 200, { activeKid: nextKey.kid, jwks: getJwks(state) });
      }

      // CPA Portal Admin Management
      if (method === 'GET' && pathname === '/api/portal/invites') {
        return sendJson(res, 200, { invites: state.portalInvites.map(sanitizeInvite) });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        requireRole(actor, ['admin', 'reviewer']);
        const body = await readJsonBody(req);
        const created = createCpaPortalInvite(state, body, actor);
        persist();
        return sendJson(res, 201, created);
      }

      if (method === 'POST' && pathname === '/api/portal/revoke-jti') {
        requireRole(actor, ['admin', 'reviewer']);
        const body = await readJsonBody(req);
        const result = revokePortalJti(state, body.jti, actor);
        persist();
        return sendJson(res, 200, result);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        return sendJson(res, 200, {
          webhooks: state.webhooks.map((w) => ({
            id: w.id,
            url: w.url,
            events: w.events,
            description: w.description,
            active: w.active,
            hasPreviousSecret: Boolean(w.previousSecret),
            createdAt: w.createdAt,
            createdBy: w.createdBy,
          })),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requireRole(actor, ['admin']);
        const body = await readJsonBody(req);
        const webhook = registerWebhook(
          state,
          { ...body, allowLoopback: Boolean(allowLoopbackWebhooks && body.allowLoopback) },
          actor
        );
        persist();
        return sendJson(res, 201, { webhook });
      }

      if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
        return sendJson(res, 200, { deliveries: state.webhookDeliveries });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([A-Za-z0-9_-]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        requireRole(actor, ['admin']);
        const rotated = rotateWebhookSecret(state, whRotateMatch[1], actor);
        persist();
        return sendJson(res, 200, rotated);
      }

      const whTestMatch = pathname.match(/^\/api\/webhooks\/([A-Za-z0-9_-]+)\/test$/);
      if (method === 'POST' && whTestMatch) {
        requireRole(actor, ['admin']);
        const wh = state.webhooks.find((w) => w.id === whTestMatch[1]);
        if (!wh) return sendJson(res, 404, { code: 'WEBHOOK_NOT_FOUND', error: 'Webhook not found.' });
        const delivery = await deliverWebhook(state, wh, 'webhook.test', { workspace: state.workspace.name });
        persist();
        return sendJson(res, 200, { delivery });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([A-Za-z0-9_-]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requireRole(actor, ['admin']);
        const delivery = await replayDelivery(state, whReplayMatch[1], actor);
        persist();
        return sendJson(res, 200, { delivery });
      }

      // API Keys
      if (method === 'GET' && pathname === '/api/api-keys') {
        requireRole(actor, ['admin']);
        return sendJson(res, 200, {
          apiKeys: state.apiKeys.map((k) => ({
            id: k.id,
            name: k.name,
            role: k.role,
            active: k.active,
            keyPrefix: `${k.key.slice(0, 10)}...`,
          })),
        });
      }

      if (method === 'POST' && pathname === '/api/api-keys') {
        requireRole(actor, ['admin']);
        const body = await readJsonBody(req);
        const role = ['admin', 'reviewer', 'auditor'].includes(body.role) ? body.role : 'auditor';
        const prefix = role === 'admin' ? 'tf_adm_' : role === 'reviewer' ? 'tf_ctl_' : 'tf_aud_';
        const key = `${prefix}${crypto.randomBytes(12).toString('hex')}`;
        const rec = {
          key,
          id: body.id || randomId('usr', 4),
          name: String(body.name || 'Service Integration'),
          role,
          active: true,
        };
        state.apiKeys.push(rec);
        appendAudit(state, {
          actor,
          action: 'API_KEY_PROVISIONED',
          resourceType: 'api_key',
          resourceId: rec.id,
          details: { name: rec.name, role: rec.role, key: rec.key },
        });
        persist();
        return sendJson(res, 201, { apiKey: rec });
      }

      // Audit Log & Exports
      if (method === 'GET' && pathname === '/api/audit') {
        return sendJson(res, 200, { auditLog: state.auditLog.slice(-100).reverse(), total: state.auditLog.length });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        return sendJson(res, 200, verifyAuditChain(state));
      }

      if (method === 'GET' && pathname === '/api/exports/nexus.csv') {
        return sendText(res, 200, 'text/csv; charset=utf-8', exportNexusSummaryCsv(state), {
          'Content-Disposition': 'attachment; filename="taxforge-nexus-summary.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/transactions.csv') {
        return sendText(res, 200, 'text/csv; charset=utf-8', exportTransactionsCsv(state), {
          'Content-Disposition': 'attachment; filename="taxforge-transactions.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/audit-pack.html') {
        return sendText(res, 200, 'text/html; charset=utf-8', exportAuditPackHtml(state));
      }

      return sendJson(res, 404, { code: 'ROUTE_NOT_FOUND', error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, {
        code: err.code || 'INTERNAL_ERROR',
        error: err.message || 'Internal server error.',
      });
    }
  });

  return {
    server,
    state,
    sseHub,
    persist,
    close() {
      sseHub.closeAll();
      return new Promise((resolve) => server.close(resolve));
    },
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || process.env.TAXFORGE_PORT || 3069);
  const host = process.env.HOST || '127.0.0.1';
  const storagePath = process.env.TAXFORGE_DATA_PATH || null;
  const { server } = createTaxForgeServer({ storagePath });
  server.listen(port, host, () => {
    process.stdout.write(`TaxForge listening on http://${host}:${port}\n`);
  });
}

module.exports = { createTaxForgeServer };
