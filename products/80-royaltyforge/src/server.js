'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const {
  randomId,
  assertNoPrototypePollution,
  actorLabel,
  hasPermission,
  canAccessLicensor,
  securityHeaders,
  getJwks,
  rotateSigningKeys,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  appendAudit,
  verifyAuditChain,
} = require('./security');
const {
  getLicensorWhtProfile,
  lintAgreement,
  createLicensor,
  createAgreement,
  certifyAgreement,
} = require('./agreement-engine');
const {
  ingestSalesEvent,
  calculatePeriodRoyalty,
} = require('./royalty-engine');
const {
  prepareRoyaltyStatement,
  certifyRoyaltyStatement,
  openRoyaltyDispute,
  resolveRoyaltyDispute,
  createComplianceWaiver,
  approveComplianceWaiver,
  revokeComplianceWaiver,
  evaluateRoyaltyGate,
  runRoyaltyPostureRadar,
} = require('./settlement-engine');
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
  exportStatementsCsv,
  exportSalesCsv,
  exportRecoupmentCsv,
  exportJournalEntriesCsv,
  renderAuditDossierHtml,
  renderPrometheusMetrics,
} = require('./exporters');
const { createSeededState } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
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
      if (chunks.length === 0) return resolve({});
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        const parsed = JSON.parse(raw);
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (e) {
        if (e.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(e);
        const err = new Error('Malformed JSON body');
        err.status = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, data, extraHeaders = {}) {
  const payload = JSON.stringify(data);
  res.writeHead(status, securityHeaders({
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    ...extraHeaders,
  }));
  res.end(payload);
}

function sendBuffer(res, status, contentType, buf, extraHeaders = {}) {
  res.writeHead(status, securityHeaders({
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...extraHeaders,
  }));
  res.end(buf);
}

function createApp(options = {}) {
  const dataPath = options.dataPath || path.join(__dirname, '..', 'data', 'royaltyforge-state.json');
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);
  const store = new AtomicStore(dataPath, createSeededState);
  const sseHub = new SseHub();

  function getActor(req) {
    const headerKey = req.headers['x-api-key'] || '';
    const auth = req.headers.authorization || '';
    const bearer = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
    const token = headerKey || bearer;
    if (!token) return null;
    return (store.state.apiKeys || []).find((k) => k.key === token) || null;
  }

  function requireAuth(req, perm = null) {
    const actor = getActor(req);
    if (!actor) {
      const err = new Error('Missing or invalid X-API-Key');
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

  function getVisibleLicensorIds(actor) {
    const visible = (store.state.licensors || []).filter((l) => canAccessLicensor(actor, l));
    return new Set(visible.map((l) => l.id));
  }

  function requireLicensorAccess(actor, licensorId) {
    const lic = (store.state.licensors || []).find((l) => l.id === licensorId);
    if (!lic) {
      const err = new Error(`Licensor not found: ${licensorId}`);
      err.status = 404;
      err.code = 'LICENSOR_NOT_FOUND';
      throw err;
    }
    if (!canAccessLicensor(actor, lic)) {
      const err = new Error(`Territory-scoped role ${actor.role} (${actor.territoryScope}) cannot access licensor in ${lic.country}/${lic.region}`);
      err.status = 403;
      err.code = 'TERRITORY_SCOPE_FORBIDDEN';
      throw err;
    }
    return lic;
  }

  function requirePortalAuth(req) {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : (req.headers['x-portal-token'] || '');
    const check = verifyPortalToken(store.state, token);
    if (!check.valid) {
      const err = new Error(`Licensor portal session invalid: ${check.code}`);
      err.status = 401;
      err.code = check.code;
      throw err;
    }
    return check.payload;
  }

  function serveStatic(res, relFile) {
    const full = path.resolve(PUBLIC_DIR, relFile);
    if (!full.startsWith(PUBLIC_DIR) || !fs.existsSync(full)) {
      sendJson(res, 404, { error: 'Not Found', code: 'STATIC_NOT_FOUND' });
      return;
    }
    const ext = path.extname(full);
    const contentType = MIME_TYPES[ext] || 'application/octet-stream';
    const data = fs.readFileSync(full);
    const extra = ext === '.js' ? { 'Access-Control-Allow-Origin': '*' } : {};
    sendBuffer(res, 200, contentType, data, extra);
  }

  async function emitDomainEvent(eventName, payload) {
    sseHub.broadcast(eventName, payload);
    const results = await dispatchEvent(store.state, eventName, payload, { allowLocalhost: allowLocalhostWebhooks });
    if (results.length > 0) {
      store.persist();
    }
    return results;
  }

  function buildOverview(actor) {
    const state = store.state;
    const visIds = getVisibleLicensorIds(actor);
    const licensors = (state.licensors || []).filter((l) => visIds.has(l.id));
    const agreements = (state.agreements || []).filter((a) => visIds.has(a.licensorId));
    const sales = (state.salesEvents || []).filter((s) => visIds.has(s.licensorId));
    const statements = (state.statements || []).filter((s) => visIds.has(s.licensorId));
    const disputes = (state.disputes || []).filter((d) => visIds.has(d.licensorId));
    const gate = evaluateRoyaltyGate(state);

    const totalGrossSalesCents = sales.reduce((acc, s) => acc + Number(s.grossSalesCents || 0), 0);
    const totalGrossRoyaltyCents = statements.reduce((acc, s) => acc + Number(s.grossRoyaltyCents || 0), 0);
    const totalRecoupedCents = statements.reduce((acc, s) => acc + Number(s.totalRecoupedCents || 0), 0);
    const totalUnrecoupedAdvanceCents = agreements.reduce((acc, a) => acc + Number(a.unrecoupedAdvanceCents || 0), 0);
    const totalWhtWithheldCents = statements.reduce((acc, s) => acc + Number(s.whtWithheldCents || 0), 0);
    const totalNetPayableCents = statements.reduce((acc, s) => acc + Number(s.netPayableCents || 0), 0);

    return {
      actor: { id: actor.id, name: actor.name, role: actor.role, territoryScope: actor.territoryScope },
      kpis: {
        licensorsCount: licensors.length,
        agreementsCount: agreements.length,
        activeAgreementsCount: agreements.filter((a) => a.status === 'ACTIVE').length,
        salesEventsCount: sales.length,
        statementsCount: statements.length,
        certifiedStatementsCount: statements.filter((s) => s.status === 'CERTIFIED').length,
        openDisputesCount: disputes.filter((d) => d.status === 'OPEN').length,
        totalGrossSalesCents,
        totalGrossRoyaltyCents,
        totalRecoupedCents,
        totalUnrecoupedAdvanceCents,
        totalWhtWithheldCents,
        totalNetPayableCents,
      },
      governance: {
        auditFreezeActive: Boolean(state.governance && state.governance.auditFreezeActive),
        auditFreezeReason: state.governance ? state.governance.auditFreezeReason : null,
        lastRadarSweepAt: state.governance ? state.governance.lastRadarSweepAt : null,
      },
      gate,
      auditIntegrity: verifyAuditChain(state.auditLog),
    };
  }

  async function handleRequest(req, res) {
    const parsedUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = parsedUrl.pathname;
    const method = (req.method || 'GET').toUpperCase();

    try {
      // Static UI Routes
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStatic(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStatic(res, 'portal.html');
      }
      if (method === 'GET' && ['/styles.css', '/app.js', '/portal.js', '/widget.js'].includes(pathname)) {
        return serveStatic(res, pathname.slice(1));
      }

      // Public Infrastructure Routes
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          product: 'RoyaltyForge',
          version: '1.0.0',
          uptimeSec: Math.floor(process.uptime()),
        });
      }
      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(store.state));
      }
      if (method === 'GET' && pathname === '/metrics') {
        const txt = renderPrometheusMetrics(store.state);
        return sendBuffer(res, 200, 'text/plain; version=0.0.4; charset=utf-8', Buffer.from(txt, 'utf8'));
      }
      if (method === 'GET' && pathname === '/api/public/widget') {
        const gate = evaluateRoyaltyGate(store.state);
        const certifiedStatements = (store.state.statements || []).filter((s) => s.status === 'CERTIFIED').length;
        const activeAgreements = (store.state.agreements || []).filter((a) => a.status === 'ACTIVE').length;
        return sendJson(res, 200, {
          product: 'RoyaltyForge',
          gateDecision: gate.decision,
          gateCleared: gate.cleared,
          activeAgreements,
          certifiedStatements,
          auditChainValid: verifyAuditChain(store.state.auditLog).valid,
          updatedAt: new Date().toISOString(),
        }, { 'Access-Control-Allow-Origin': '*' });
      }

      // External Licensor Portal Auth & Scoped Endpoints (explicit paths — never shadows /api/portal/invites)
      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const email = String(body.email || '').trim().toLowerCase();
        const pin = String(body.pin || '').trim();
        const invite = (store.state.portalInvites || []).find(
          (inv) => inv.status === 'ACTIVE' && inv.contactEmail.toLowerCase() === email && verifyPin(pin, inv.pinHash)
        );
        if (!invite) {
          return sendJson(res, 401, { error: 'Invalid licensor email or PIN', code: 'PORTAL_INVALID_CREDENTIALS' });
        }
        const issued = store.mutate((st) => {
          const tok = issuePortalToken(st, {
            inviteId: invite.id,
            licensorId: invite.licensorId,
            email: invite.contactEmail,
          });
          if (!Array.isArray(invite.activeJtis)) invite.activeJtis = [];
          invite.activeJtis.push(tok.jti);
          appendAudit(st, {
            action: 'portal.login',
            actor: `licensor:${invite.contactEmail}`,
            licensorId: invite.licensorId,
            targetId: invite.id,
            details: { jti: tok.jti },
          });
          return tok;
        });
        return sendJson(res, 200, {
          token: issued.token,
          expiresAt: issued.expiresAt,
          licensorId: invite.licensorId,
          licensorName: invite.licensorName,
        });
      }

      if (method === 'GET' && pathname === '/api/portal/me') {
        const claims = requirePortalAuth(req);
        const requestedLicensor = parsedUrl.searchParams.get('licensorId');
        if (requestedLicensor && requestedLicensor !== claims.licensorId) {
          return sendJson(res, 403, { error: 'Cross-licensor portal access forbidden', code: 'PORTAL_LICENSOR_ISOLATION' });
        }
        const lic = (store.state.licensors || []).find((l) => l.id === claims.licensorId);
        if (!lic) {
          return sendJson(res, 404, { error: 'Licensor not found', code: 'LICENSOR_NOT_FOUND' });
        }
        const wht = getLicensorWhtProfile(lic);
        const agreements = (store.state.agreements || [])
          .filter((a) => a.licensorId === lic.id)
          .map((a) => ({
            id: a.id,
            title: a.title,
            ipType: a.ipType,
            calculationBasis: a.calculationBasis,
            tierMode: a.tierMode,
            currency: a.currency,
            advanceCents: a.advanceCents,
            unrecoupedAdvanceCents: a.unrecoupedAdvanceCents,
            minimumGuaranteeCents: a.minimumGuaranteeCents,
            crossCollateralGroupId: a.crossCollateralGroupId,
            effectiveFrom: a.effectiveFrom,
            effectiveTo: a.effectiveTo,
            status: a.status,
            certificateToken: a.certificate ? a.certificate.token : null,
          }));
        const statements = (store.state.statements || [])
          .filter((s) => s.licensorId === lic.id && s.status === 'CERTIFIED')
          .map((s) => ({
            id: s.id,
            agreementId: s.agreementId,
            agreementTitle: s.agreementTitle,
            period: s.period,
            currency: s.currency,
            grossSalesCents: s.grossSalesCents,
            cappedDeductionsCents: s.cappedDeductionsCents,
            netReceiptsCents: s.netReceiptsCents,
            grossRoyaltyCents: s.grossRoyaltyCents,
            reserveHeldCents: s.reserveHeldCents,
            reserveReleasedCents: s.reserveReleasedCents,
            totalRecoupedCents: s.totalRecoupedCents,
            mgShortfallCents: s.mgShortfallCents,
            whtRateBps: s.whtRateBps,
            whtWithheldCents: s.whtWithheldCents,
            netPayableCents: s.netPayableCents,
            splitWaterfall: s.splitWaterfall,
            certifiedAt: s.certifiedAt,
            certificateToken: s.certificate ? s.certificate.token : null,
          }));
        const disputes = (store.state.disputes || [])
          .filter((d) => d.licensorId === lic.id)
          .map((d) => ({
            id: d.id,
            agreementId: d.agreementId,
            statementId: d.statementId,
            category: d.category,
            severity: d.severity,
            description: d.description,
            claimedUnderpaymentCents: d.claimedUnderpaymentCents,
            approvedAdjustmentCents: d.approvedAdjustmentCents,
            auditFeeShifted: d.auditFeeShifted,
            status: d.status,
            createdAt: d.createdAt,
            certificateToken: d.certificate ? d.certificate.token : null,
          }));
        return sendJson(res, 200, {
          licensor: {
            id: lic.id,
            legalName: lic.legalName,
            email: lic.email,
            country: lic.country,
            defaultCurrency: lic.defaultCurrency,
            payoutMethod: lic.payoutMethod,
            whtProfile: wht,
          },
          agreements,
          statements,
          disputes,
        });
      }

      if (method === 'POST' && pathname === '/api/portal/disputes') {
        const claims = requirePortalAuth(req);
        const body = await readJsonBody(req);
        const agr = (store.state.agreements || []).find((a) => a.id === body.agreementId);
        if (!agr || agr.licensorId !== claims.licensorId) {
          return sendJson(res, 403, { error: 'Cannot open dispute for another licensor agreement', code: 'PORTAL_LICENSOR_ISOLATION' });
        }
        const dispute = store.mutate((st) => openRoyaltyDispute(st, `licensor:${claims.email}`, body));
        await emitDomainEvent('dispute.opened', { disputeId: dispute.id, agreementId: dispute.agreementId, licensorId: dispute.licensorId });
        return sendJson(res, 201, dispute);
      }

      // SSE Stream
      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, 'overview:read');
        res.writeHead(200, securityHeaders({
          'Content-Type': 'text/event-stream; charset=utf-8',
          Connection: 'keep-alive',
          'Cache-Control': 'no-cache, no-transform',
        }));
        sseHub.addClient(res, { actorId: actor.id, role: actor.role });
        return;
      }

      // Overview
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, 'overview:read');
        return sendJson(res, 200, buildOverview(actor));
      }

      // Licensors
      if (method === 'GET' && pathname === '/api/licensors') {
        const actor = requireAuth(req, 'licensor:read');
        const visIds = getVisibleLicensorIds(actor);
        const items = (store.state.licensors || [])
          .filter((l) => visIds.has(l.id))
          .map((l) => ({ ...l, whtProfile: getLicensorWhtProfile(l) }));
        return sendJson(res, 200, { licensors: items });
      }
      if (method === 'POST' && pathname === '/api/licensors') {
        const actor = requireAuth(req, 'licensor:write');
        const body = await readJsonBody(req);
        const lic = store.mutate((st) => createLicensor(st, actor, body));
        await emitDomainEvent('licensor.created', { licensorId: lic.id, legalName: lic.legalName, country: lic.country });
        return sendJson(res, 201, { ...lic, whtProfile: getLicensorWhtProfile(lic) });
      }

      // Agreements
      if (method === 'POST' && pathname === '/api/agreements/lint') {
        requireAuth(req, 'agreement:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, lintAgreement(body));
      }
      if (method === 'GET' && pathname === '/api/agreements') {
        const actor = requireAuth(req, 'agreement:read');
        const visIds = getVisibleLicensorIds(actor);
        const items = (store.state.agreements || []).filter((a) => visIds.has(a.licensorId));
        return sendJson(res, 200, { agreements: items });
      }
      if (method === 'POST' && pathname === '/api/agreements') {
        const actor = requireAuth(req, 'agreement:write');
        const body = await readJsonBody(req);
        requireLicensorAccess(actor, body.licensorId);
        const agr = store.mutate((st) => createAgreement(st, actor, body));
        await emitDomainEvent('agreement.created', { agreementId: agr.id, licensorId: agr.licensorId, title: agr.title });
        return sendJson(res, 201, agr);
      }
      const agrCertMatch = pathname.match(/^\/api\/agreements\/([^/]+)\/certify$/);
      if (method === 'POST' && agrCertMatch) {
        const actor = requireAuth(req, 'agreement:certify');
        const agrId = decodeURIComponent(agrCertMatch[1]);
        const target = (store.state.agreements || []).find((a) => a.id === agrId);
        if (target) requireLicensorAccess(actor, target.licensorId);
        const agr = store.mutate((st) => certifyAgreement(st, actor, agrId));
        await emitDomainEvent('agreement.certified', { agreementId: agr.id, licensorId: agr.licensorId, certToken: agr.certificate.token });
        return sendJson(res, 200, agr);
      }

      // Sales Events
      if (method === 'GET' && pathname === '/api/sales') {
        const actor = requireAuth(req, 'sales:read');
        const visIds = getVisibleLicensorIds(actor);
        const agrFilter = parsedUrl.searchParams.get('agreementId');
        const periodFilter = parsedUrl.searchParams.get('period');
        const items = (store.state.salesEvents || []).filter(
          (s) =>
            visIds.has(s.licensorId) &&
            (!agrFilter || s.agreementId === agrFilter) &&
            (!periodFilter || s.period === periodFilter)
        );
        return sendJson(res, 200, { sales: items });
      }
      if (method === 'POST' && pathname === '/api/sales') {
        const actor = requireAuth(req, 'sales:write');
        const body = await readJsonBody(req);
        const targetAgr = (store.state.agreements || []).find((a) => a.id === body.agreementId);
        if (targetAgr) requireLicensorAccess(actor, targetAgr.licensorId);
        const sale = store.mutate((st) => ingestSalesEvent(st, actor, body));
        await emitDomainEvent('sales.ingested', {
          saleId: sale.id,
          agreementId: sale.agreementId,
          period: sale.period,
          complianceFlags: sale.complianceFlags,
        });
        return sendJson(res, 201, sale);
      }

      // Statements
      if (method === 'POST' && pathname === '/api/statements/preview') {
        const actor = requireAuth(req, 'statement:read');
        const body = await readJsonBody(req);
        const targetAgr = (store.state.agreements || []).find((a) => a.id === body.agreementId);
        if (targetAgr) requireLicensorAccess(actor, targetAgr.licensorId);
        const calc = calculatePeriodRoyalty(store.state, body.agreementId, String(body.period || ''), {
          isAnnualTrueUp: Boolean(body.isAnnualTrueUp),
        });
        return sendJson(res, 200, calc);
      }
      if (method === 'GET' && pathname === '/api/statements') {
        const actor = requireAuth(req, 'statement:read');
        const visIds = getVisibleLicensorIds(actor);
        const items = (store.state.statements || []).filter((s) => visIds.has(s.licensorId));
        return sendJson(res, 200, { statements: items });
      }
      if (method === 'POST' && pathname === '/api/statements') {
        const actor = requireAuth(req, 'statement:write');
        const body = await readJsonBody(req);
        const targetAgr = (store.state.agreements || []).find((a) => a.id === body.agreementId);
        if (targetAgr) requireLicensorAccess(actor, targetAgr.licensorId);
        const stmt = store.mutate((st) => prepareRoyaltyStatement(st, actor, body));
        await emitDomainEvent('statement.prepared', { statementId: stmt.id, agreementId: stmt.agreementId, period: stmt.period });
        return sendJson(res, 201, stmt);
      }
      const stmtCertMatch = pathname.match(/^\/api\/statements\/([^/]+)\/certify$/);
      if (method === 'POST' && stmtCertMatch) {
        const actor = requireAuth(req, 'statement:certify');
        const stmtId = decodeURIComponent(stmtCertMatch[1]);
        const target = (store.state.statements || []).find((s) => s.id === stmtId);
        if (target) requireLicensorAccess(actor, target.licensorId);
        const stmt = store.mutate((st) => certifyRoyaltyStatement(st, actor, stmtId));
        await emitDomainEvent('statement.certified', {
          statementId: stmt.id,
          agreementId: stmt.agreementId,
          period: stmt.period,
          netPayableCents: stmt.netPayableCents,
        });
        return sendJson(res, 200, stmt);
      }

      // Compliance Payout Gate
      if (method === 'GET' && pathname === '/api/gate') {
        requireAuth(req, 'gate:read');
        const agreementId = parsedUrl.searchParams.get('agreementId') || null;
        return sendJson(res, 200, evaluateRoyaltyGate(store.state, agreementId));
      }

      // Disputes & True-Ups (RFRT1)
      if (method === 'GET' && pathname === '/api/disputes') {
        const actor = requireAuth(req, 'dispute:read');
        const visIds = getVisibleLicensorIds(actor);
        const items = (store.state.disputes || []).filter((d) => visIds.has(d.licensorId));
        return sendJson(res, 200, { disputes: items });
      }
      if (method === 'POST' && pathname === '/api/disputes') {
        const actor = requireAuth(req, 'dispute:write');
        const body = await readJsonBody(req);
        const targetAgr = (store.state.agreements || []).find((a) => a.id === body.agreementId);
        if (targetAgr) requireLicensorAccess(actor, targetAgr.licensorId);
        const dsp = store.mutate((st) => openRoyaltyDispute(st, actor, body));
        await emitDomainEvent('dispute.opened', { disputeId: dsp.id, agreementId: dsp.agreementId });
        return sendJson(res, 201, dsp);
      }
      const dspResolveMatch = pathname.match(/^\/api\/disputes\/([^/]+)\/resolve$/);
      if (method === 'POST' && dspResolveMatch) {
        const actor = requireAuth(req, 'dispute:certify');
        const body = await readJsonBody(req);
        const dspId = decodeURIComponent(dspResolveMatch[1]);
        const target = (store.state.disputes || []).find((d) => d.id === dspId);
        if (target) requireLicensorAccess(actor, target.licensorId);
        const dsp = store.mutate((st) => resolveRoyaltyDispute(st, actor, dspId, body));
        await emitDomainEvent('dispute.resolved', {
          disputeId: dsp.id,
          agreementId: dsp.agreementId,
          approvedAdjustmentCents: dsp.approvedAdjustmentCents,
          auditFeeShifted: dsp.auditFeeShifted,
        });
        return sendJson(res, 200, dsp);
      }

      // Waivers (RFWA1)
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waiver:read');
        const visIds = getVisibleLicensorIds(actor);
        const items = (store.state.waivers || []).filter((w) => visIds.has(w.licensorId));
        return sendJson(res, 200, { waivers: items });
      }
      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waiver:write');
        const body = await readJsonBody(req);
        const targetAgr = (store.state.agreements || []).find((a) => a.id === body.agreementId);
        if (targetAgr) requireLicensorAccess(actor, targetAgr.licensorId);
        const w = store.mutate((st) => createComplianceWaiver(st, actor, body));
        await emitDomainEvent('waiver.requested', { waiverId: w.id, agreementId: w.agreementId, reasonCode: w.reasonCode });
        return sendJson(res, 201, w);
      }
      const waivAppMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waivAppMatch) {
        const actor = requireAuth(req, 'waiver:approve');
        const waivId = decodeURIComponent(waivAppMatch[1]);
        const w = store.mutate((st) => approveComplianceWaiver(st, actor, waivId));
        await emitDomainEvent('waiver.approved', { waiverId: w.id, agreementId: w.agreementId });
        return sendJson(res, 200, w);
      }
      const waivRevMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && waivRevMatch) {
        const actor = requireAuth(req, 'waiver:approve');
        const waivId = decodeURIComponent(waivRevMatch[1]);
        const w = store.mutate((st) => revokeComplianceWaiver(st, actor, waivId));
        await emitDomainEvent('waiver.revoked', { waiverId: w.id, agreementId: w.agreementId });
        return sendJson(res, 200, w);
      }

      // Vault (AES-256-GCM AAD 7-Year License & Tax Vault)
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:read');
        const visIds = getVisibleLicensorIds(actor);
        const docs = ((store.state.vault && store.state.vault.documents) || [])
          .filter((d) => visIds.has(d.licensorId))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, {
          activeKekId: store.state.vault ? store.state.vault.activeKekId : null,
          documents: docs,
        });
      }
      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:write');
        const body = await readJsonBody(req);
        requireLicensorAccess(actor, body.licensorId);
        const doc = store.mutate((st) => storeVaultDocument(st, actor, body));
        return sendJson(res, 201, doc);
      }
      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, 'vault:legal_hold');
        const resRot = store.mutate((st) => rotateVaultKek(st, actor));
        return sendJson(res, 200, resRot);
      }
      const vaultDecMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'GET' && vaultDecMatch) {
        const actor = requireAuth(req, 'vault:decrypt');
        const docId = decodeURIComponent(vaultDecMatch[1]);
        const existing = ((store.state.vault && store.state.vault.documents) || []).find((d) => d.id === docId);
        if (existing) requireLicensorAccess(actor, existing.licensorId);
        const dec = store.mutate((st) => decryptVaultDocument(st, actor, docId));
        return sendJson(res, 200, dec);
      }
      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, 'vault:legal_hold');
        const body = await readJsonBody(req);
        const docId = decodeURIComponent(vaultHoldMatch[1]);
        const updated = store.mutate((st) => setLegalHold(st, actor, docId, body.legalHold, body.reason));
        return sendJson(res, 200, updated);
      }
      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, 'vault:legal_hold');
        const docId = decodeURIComponent(vaultShredMatch[1]);
        const shredded = store.mutate((st) => shredVaultDocument(st, actor, docId));
        return sendJson(res, 200, shredded);
      }

      // Admin Portal Invite Management
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requireAuth(req, 'portal:manage');
        const invites = (store.state.portalInvites || []).map((inv) => ({
          id: inv.id,
          licensorId: inv.licensorId,
          licensorName: inv.licensorName,
          contactEmail: inv.contactEmail,
          status: inv.status,
          activeSessionCount: (inv.activeJtis || []).length,
          createdBy: inv.createdBy,
          createdAt: inv.createdAt,
        }));
        return sendJson(res, 200, { invites });
      }
      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:manage');
        const body = await readJsonBody(req);
        const lic = requireLicensorAccess(actor, body.licensorId);
        const pin = String(body.pin || Math.floor(100000 + Math.random() * 900000));
        if (pin.length < 4) {
          return sendJson(res, 400, { error: 'PIN must be at least 4 characters', code: 'INVALID_PIN' });
        }
        const invite = store.mutate((st) => {
          const rec = {
            id: randomId('pinv'),
            licensorId: lic.id,
            licensorName: lic.legalName,
            contactEmail: String(body.contactEmail || lic.email).trim().toLowerCase(),
            pinHash: hashPin(pin),
            status: 'ACTIVE',
            activeJtis: [],
            createdBy: actorLabel(actor),
            createdAt: new Date().toISOString(),
          };
          if (!Array.isArray(st.portalInvites)) st.portalInvites = [];
          st.portalInvites.push(rec);
          appendAudit(st, {
            action: 'portal.invite_created',
            actor,
            licensorId: lic.id,
            targetId: rec.id,
            details: { contactEmail: rec.contactEmail },
          });
          return rec;
        });
        return sendJson(res, 201, {
          id: invite.id,
          licensorId: invite.licensorId,
          licensorName: invite.licensorName,
          contactEmail: invite.contactEmail,
          pin,
          status: invite.status,
        });
      }
      const invRevMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && invRevMatch) {
        const actor = requireAuth(req, 'portal:manage');
        const invId = decodeURIComponent(invRevMatch[1]);
        const result = store.mutate((st) => {
          const inv = (st.portalInvites || []).find((i) => i.id === invId);
          if (!inv) {
            const err = new Error('Portal invite not found');
            err.status = 404;
            err.code = 'PORTAL_INVITE_NOT_FOUND';
            throw err;
          }
          inv.status = 'REVOKED';
          if (!Array.isArray(st.security.revokedPortalJtis)) st.security.revokedPortalJtis = [];
          for (const jti of inv.activeJtis || []) {
            if (!st.security.revokedPortalJtis.includes(jti)) {
              st.security.revokedPortalJtis.push(jti);
            }
          }
          appendAudit(st, {
            action: 'portal.invite_revoked',
            actor,
            licensorId: inv.licensorId,
            targetId: inv.id,
            details: { revokedSessions: (inv.activeJtis || []).length },
          });
          return { id: inv.id, status: inv.status, revokedSessions: (inv.activeJtis || []).length };
        });
        return sendJson(res, 200, result);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, 'webhook:read');
        return sendJson(res, 200, { webhooks: store.state.webhooks || [] });
      }
      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, 'webhook:write');
        const body = await readJsonBody(req);
        const ep = store.mutate((st) => createWebhookEndpoint(st, actor, body, { allowLocalhost: allowLocalhostWebhooks }));
        return sendJson(res, 201, ep);
      }
      const whRotMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotMatch) {
        const actor = requireAuth(req, 'webhook:write');
        const whId = decodeURIComponent(whRotMatch[1]);
        const ep = store.mutate((st) => rotateWebhookSecret(st, actor, whId));
        return sendJson(res, 200, ep);
      }
      if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
        requireAuth(req, 'webhook:read');
        return sendJson(res, 200, { deliveries: store.state.webhookDeliveries || [] });
      }
      const whRepMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whRepMatch) {
        const actor = requireAuth(req, 'webhook:write');
        const delId = decodeURIComponent(whRepMatch[1]);
        const replayed = await replayDelivery(store.state, actor, delId, { allowLocalhost: allowLocalhostWebhooks });
        store.persist();
        return sendJson(res, 200, replayed);
      }

      // Radar Sweep (RFPS1)
      if (method === 'POST' && pathname === '/api/radar/sweep') {
        const actor = requireAuth(req, 'radar:run');
        const body = await readJsonBody(req);
        const force = Boolean(body.force) && actor.role === 'ADMIN';
        const sweep = store.mutate((st) => runRoyaltyPostureRadar(st, actor, { force }));
        await emitDomainEvent('radar.sweep_completed', { sweepId: sweep.id, gateCleared: sweep.gate.cleared });
        return sendJson(res, 200, sweep);
      }
      if (method === 'GET' && pathname === '/api/radar/sweeps') {
        requireAuth(req, 'overview:read');
        return sendJson(res, 200, { sweeps: store.state.radarSweeps || [] });
      }

      // Global Royalty Audit Freeze
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, 'freeze:manage');
        const body = await readJsonBody(req);
        const active = Boolean(body.active);
        const reason = String(body.reason || (active ? 'Statutory Royalty Audit Freeze' : 'Audit Freeze Lifted')).trim();
        const gov = store.mutate((st) => {
          if (!st.governance) st.governance = {};
          st.governance.auditFreezeActive = active;
          st.governance.auditFreezeReason = active ? reason : null;
          appendAudit(st, {
            action: active ? 'governance.audit_freeze_enabled' : 'governance.audit_freeze_lifted',
            actor,
            targetId: 'governance',
            details: { active, reason },
          });
          return st.governance;
        });
        await emitDomainEvent('governance.freeze_changed', { active, reason });
        return sendJson(res, 200, gov);
      }

      // Security JWKS Rotation
      if (method === 'POST' && pathname === '/api/security/jwks/rotate') {
        const actor = requireAuth(req, 'freeze:manage');
        const rotated = store.mutate((st) => rotateSigningKeys(st, actor));
        return sendJson(res, 200, rotated);
      }

      // Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        requireAuth(req, 'audit:read');
        const limit = Math.min(500, Math.max(1, Number(parsedUrl.searchParams.get('limit') || 100)));
        const entries = (store.state.auditLog || []).slice(-limit).reverse();
        return sendJson(res, 200, { auditLog: entries, integrity: verifyAuditChain(store.state.auditLog) });
      }
      if (method === 'GET' && pathname === '/api/audit/verify') {
        requireAuth(req, 'audit:read');
        return sendJson(res, 200, verifyAuditChain(store.state.auditLog));
      }

      // Exports (Raw UTF-8 BOM CSVs + XSS-Safe A4 Dossier HTML)
      if (method === 'GET' && pathname === '/api/exports/statements.csv') {
        const actor = requireAuth(req, 'export:read');
        const buf = exportStatementsCsv(store.state, getVisibleLicensorIds(actor));
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="royaltyforge-statements.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/sales.csv') {
        const actor = requireAuth(req, 'export:read');
        const buf = exportSalesCsv(store.state, getVisibleLicensorIds(actor));
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="royaltyforge-sales.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/recoupment.csv') {
        const actor = requireAuth(req, 'export:read');
        const buf = exportRecoupmentCsv(store.state, getVisibleLicensorIds(actor));
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="royaltyforge-recoupment.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/journal-entries.csv') {
        const actor = requireAuth(req, 'export:read');
        const buf = exportJournalEntriesCsv(store.state, getVisibleLicensorIds(actor));
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="royaltyforge-journal-entries.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/dossier.html') {
        const actor = requireAuth(req, 'export:read');
        const html = renderAuditDossierHtml(store.state, getVisibleLicensorIds(actor));
        return sendBuffer(res, 200, 'text/html; charset=utf-8', Buffer.from(html, 'utf8'));
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      const body = {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
      };
      if (err.details) body.details = err.details;
      if (err.retryAfterSec) body.retryAfterSec = err.retryAfterSec;
      return sendJson(res, status, body);
    }
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res);
  });

  function close() {
    sseHub.closeAll();
    return new Promise((resolve) => server.close(() => resolve()));
  }

  return { server, store, sseHub, close };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3080);
  const host = process.env.HOST || '127.0.0.1';
  const app = createApp({
    dataPath: process.env.ROYALTYFORGE_DATA || path.join(__dirname, '..', 'data', 'royaltyforge-state.json'),
    allowLocalhostWebhooks: process.env.ROYALTYFORGE_ALLOW_LOCAL_WEBHOOKS === 'true',
  });
  app.server.listen(port, host, () => {
    console.log(`RoyaltyForge v1.0 listening on http://${host}:${port}`);
  });
}

module.exports = { createApp };
