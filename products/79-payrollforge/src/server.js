'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const {
  randomId,
  getPublicJwks,
  rotateSigningKeys,
  verifyCertificateToken,
  hashPin,
  verifyPin,
  signPortalToken,
  verifyPortalToken,
  assertNoPrototypePollution,
  appendAudit,
  verifyAuditChain,
  hasPermission,
  canAccessContractor,
  securityHeaders,
  toBigIntCents,
} = require('./security');
const {
  scoreMisclassification,
  lintContractorAgreement,
  createMisclassAssessment,
  certifyMisclassAssessment,
} = require('./misclass-engine');
const {
  getContractorTaxStatus,
  submitTaxForm,
  calculateWithholding,
  compute1099Summary,
  prepareTaxFiling,
  certifyTaxFiling,
} = require('./tax-engine');
const {
  ingestContractorInvoice,
  evaluateContractorPayoutGate,
  createPayoutBatch,
  certifyPayoutBatch,
  createComplianceWaiver,
  approveComplianceWaiver,
  revokeComplianceWaiver,
  openContractorDispute,
  resolveContractorDispute,
  runComplianceRadarSweep,
} = require('./payout-engine');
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
  exportContractorsCsv,
  exportPayoutsCsv,
  export1099NecCsv,
  exportWithholdingJeCsv,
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
  const dataPath = options.dataPath || path.join(__dirname, '..', 'data', 'payrollforge-state.json');
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);
  const store = new AtomicStore(dataPath, createSeededState);
  store.load();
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

  function requireContractorAccess(actor, contractor) {
    if (!canAccessContractor(actor, contractor)) {
      const err = new Error(`Country-scoped role ${actor.role} cannot access contractor in ${contractor.country}`);
      err.status = 403;
      err.code = 'COUNTRY_SCOPE_FORBIDDEN';
      throw err;
    }
  }

  function requirePortalAuth(req) {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : (req.headers['x-portal-token'] || '');
    const check = verifyPortalToken(store.state, token);
    if (!check.valid) {
      const err = new Error(`Contractor portal session invalid: ${check.error}`);
      err.status = 401;
      err.code = check.error;
      throw err;
    }
    return check.payload;
  }

  function buildPortfolioOverview(actor) {
    const state = store.state;
    const visibleContractors = (state.contractors || []).filter((c) => canAccessContractor(actor, c));
    const visibleIds = new Set(visibleContractors.map((c) => c.id));
    const visibleInvoices = (state.invoices || []).filter((i) => visibleIds.has(i.contractorId));
    const visibleBatches = (state.payoutBatches || []).filter((b) => b.contractorIds.some((id) => visibleIds.has(id)));
    const tax1099 = compute1099Summary(state, state.organization.taxYear || 2026);

    let criticalMisclassCount = 0;
    let backupWithholdingActiveCount = 0;
    let expiringW8Count = 0;
    let totalPenaltyExposureCents = 0;

    const enrichedContractors = visibleContractors.map((c) => {
      const taxStatus = getContractorTaxStatus(c);
      const assessment = (state.assessments || []).find((a) => a.id === c.latestAssessmentId);
      if (c.misclassRiskTier === 'CRITICAL') criticalMisclassCount += 1;
      if (taxStatus.backupWithholdingRequired) backupWithholdingActiveCount += 1;
      if (taxStatus.status === 'EXPIRING_SOON' || taxStatus.status === 'EXPIRED_W8') expiringW8Count += 1;
      if (assessment) totalPenaltyExposureCents += Number(assessment.estimatedPenaltyExposureCents || 0);
      return {
        ...c,
        taxStatus,
        estimatedPenaltyExposureCents: assessment ? assessment.estimatedPenaltyExposureCents : 0,
      };
    });

    const totalGrossUsdCents = visibleInvoices.reduce((s, i) => s + Number(i.grossUsdCents || 0), 0);
    const totalWithheldUsdCents = visibleInvoices.reduce((s, i) => s + Number(i.withheldUsdCents || 0), 0);
    const totalNetUsdCents = visibleInvoices.reduce((s, i) => s + Number(i.netUsdCents || 0), 0);

    return {
      organization: state.organization,
      globalAuditFreeze: state.globalAuditFreeze,
      kpis: {
        contractorCount: visibleContractors.length,
        criticalMisclassCount,
        backupWithholdingActiveCount,
        expiringW8Count,
        totalPenaltyExposureCents,
        totalGrossUsdCents,
        totalWithheldUsdCents,
        totalNetUsdCents,
        certifiedBatchCount: visibleBatches.filter((b) => b.status === 'CERTIFIED').length,
        reportable1099Count: tax1099.total1099ReportableCount,
        openDisputeCount: (state.disputes || []).filter((d) => d.status === 'OPEN' && visibleIds.has(d.contractorId)).length,
        activeWaiverCount: (state.waivers || []).filter((w) => w.status === 'ACTIVE' && visibleIds.has(w.contractorId)).length,
      },
      contractors: enrichedContractors,
      lastRadarSweep: state.lastRadarSweep,
      auditChain: verifyAuditChain(state.auditLog || []),
    };
  }

  function sanitizeContractorForPortal(contractor) {
    // ZERO-LEAKAGE: strips internal penalty exposure estimates, internal risk notes, other contractors' data
    const taxStatus = getContractorTaxStatus(contractor);
    return {
      id: contractor.id,
      legalName: contractor.legalName,
      email: contractor.email,
      country: contractor.country,
      entityType: contractor.entityType,
      isUsPerson: contractor.isUsPerson,
      defaultCurrency: contractor.defaultCurrency,
      status: contractor.status,
      taxForm: contractor.taxForm ? {
        formType: contractor.taxForm.formType,
        signedAt: contractor.taxForm.signedAt,
        expiresOn: contractor.taxForm.expiresOn,
        tinMasked: contractor.taxForm.tinMasked || contractor.taxForm.foreignTinMasked,
        tinStatus: contractor.taxForm.tinStatus || 'ON_FILE',
      } : null,
      taxStatus: {
        requiredForm: taxStatus.requiredForm,
        status: taxStatus.status,
        expiresOn: taxStatus.expiresOn || null,
        daysToExpiry: taxStatus.daysToExpiry,
        withholdingRateBps: taxStatus.withholdingRateBps,
        withholdingReason: taxStatus.withholdingReason,
      },
    };
  }

  function serveStaticFile(res, relFile) {
    const safePath = path.normalize(path.join(PUBLIC_DIR, relFile));
    if (!safePath.startsWith(PUBLIC_DIR) || !fs.existsSync(safePath)) {
      return sendJson(res, 404, { error: 'NOT_FOUND' });
    }
    const ext = path.extname(safePath);
    const buf = fs.readFileSync(safePath);
    const extra = relFile === 'widget.js' ? { 'Access-Control-Allow-Origin': '*' } : {};
    return sendBuffer(res, 200, MIME_TYPES[ext] || 'application/octet-stream', buf, extra);
  }

  async function emitEvent(eventName, payload) {
    sseHub.broadcast(eventName, payload);
    await dispatchEvent(store.state, eventName, payload, { allowLocalhost: allowLocalhostWebhooks });
    store.save();
  }

  const server = http.createServer(async (req, res) => {
    try {
      const parsedUrl = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
      const pathname = parsedUrl.pathname;
      const method = req.method.toUpperCase();

      // --- Public Static & Discovery Routes ---
      if (method === 'GET' && pathname === '/') return serveStaticFile(res, 'index.html');
      if (method === 'GET' && pathname === '/portal') return serveStaticFile(res, 'portal.html');
      if (method === 'GET' && ['/app.js', '/portal.js', '/styles.css', '/widget.js'].includes(pathname)) {
        return serveStaticFile(res, pathname.slice(1));
      }
      if (method === 'GET' && pathname === '/api/health') {
        return sendJson(res, 200, {
          status: 'ok',
          product: 'PayrollForge',
          version: '1.0.0',
          organization: store.state.organization.name,
          contractors: (store.state.contractors || []).length,
          globalAuditFreeze: Boolean(store.state.globalAuditFreeze?.active),
        });
      }
      if (method === 'GET' && (pathname === '/.well-known/jwks.json' || pathname === '/.well-known/payrollforge-keys.json')) {
        return sendJson(res, 200, getPublicJwks(store.state));
      }
      if (method === 'GET' && pathname === '/metrics') {
        const text = renderPrometheusMetrics(store.state);
        return sendBuffer(res, 200, 'text/plain; version=0.0.4; charset=utf-8', Buffer.from(text, 'utf8'));
      }
      if (method === 'GET' && pathname === '/api/public/posture') {
        const contractors = store.state.contractors || [];
        const critical = contractors.filter((c) => c.misclassRiskTier === 'CRITICAL').length;
        const score = contractors.length === 0 ? 100 : Math.round(((contractors.length - critical) / contractors.length) * 100);
        return sendJson(res, 200, {
          product: 'PayrollForge',
          organization: store.state.organization.name,
          postureScore: score,
          activeContractors: contractors.length,
          certifiedBatches: (store.state.payoutBatches || []).filter((b) => b.status === 'CERTIFIED').length,
          auditChainValid: verifyAuditChain(store.state.auditLog || []).valid,
        }, { 'Access-Control-Allow-Origin': '*' });
      }

      // --- Live SSE Events ---
      if (method === 'GET' && pathname === '/api/events') {
        const keyParam = parsedUrl.searchParams.get('apiKey');
        if (keyParam && !req.headers['x-api-key']) req.headers['x-api-key'] = keyParam;
        const actor = requireAuth(req);
        sseHub.subscribe(req, res, { actorId: actor.id, role: actor.role });
        return;
      }

      // --- Zero-Leakage Contractor Portal Public Auth & Scoped API ---
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const inviteCode = String(body.inviteCode || '').trim();
        const pin = String(body.pin || '').trim();
        const invite = (store.state.portalInvites || []).find((i) => i.inviteCode === inviteCode && i.active);
        if (!invite || !verifyPin(pin, invite.pinHash)) {
          return sendJson(res, 401, { error: 'INVALID_PORTAL_CREDENTIALS', message: 'Invalid invite code or PIN' });
        }
        const contractor = (store.state.contractors || []).find((c) => c.id === invite.contractorId);
        if (!contractor) {
          return sendJson(res, 404, { error: 'CONTRACTOR_NOT_FOUND' });
        }
        const signed = signPortalToken(store.state, {
          inviteId: invite.id,
          contractorId: contractor.id,
          contractorName: contractor.legalName,
        });
        appendAudit(store.state, { id: `portal:${contractor.id}`, role: 'CONTRACTOR_PORTAL' }, 'portal.authenticated', contractor.id, { jti: signed.jti });
        store.save();
        return sendJson(res, 200, {
          token: signed.token,
          jti: signed.jti,
          expiresAt: signed.expiresAt,
          contractor: sanitizeContractorForPortal(contractor),
        });
      }

      if (pathname.startsWith('/api/portal/me')) {
        const claims = requirePortalAuth(req);
        const requestedCid = parsedUrl.searchParams.get('contractorId');
        if (requestedCid && requestedCid !== claims.contractorId) {
          return sendJson(res, 403, { error: 'CROSS_CONTRACTOR_FORBIDDEN', message: 'Portal session is strictly pinned to your own contractor profile' });
        }
        const contractor = (store.state.contractors || []).find((c) => c.id === claims.contractorId);
        if (!contractor) return sendJson(res, 404, { error: 'CONTRACTOR_NOT_FOUND' });

        if (method === 'GET' && pathname === '/api/portal/me') {
          const myInvoices = (store.state.invoices || []).filter((i) => i.contractorId === contractor.id);
          const myDisputes = (store.state.disputes || []).filter((d) => d.contractorId === contractor.id);
          const myFilings = (store.state.taxFilings || [])
            .filter((f) => f.contractorId === contractor.id && f.status === 'CERTIFIED')
            .map((f) => ({
              id: f.id,
              taxYear: f.taxYear,
              form: f.form,
              box1NonemployeeCompCents: f.box1NonemployeeCompCents,
              box4FederalTaxWithheldCents: f.box4FederalTaxWithheldCents,
              certId: f.certificate ? f.certificate.certId : null,
            }));
          return sendJson(res, 200, {
            contractor: sanitizeContractorForPortal(contractor),
            invoices: myInvoices,
            disputes: myDisputes,
            taxFilings: myFilings,
          });
        }

        if (method === 'POST' && pathname === '/api/portal/me/tax-form') {
          const body = await readJsonBody(req);
          if (body.contractorId && body.contractorId !== contractor.id) {
            return sendJson(res, 403, { error: 'CROSS_CONTRACTOR_FORBIDDEN' });
          }
          const result = submitTaxForm(store.state, { id: `portal:${contractor.id}`, role: 'CONTRACTOR_PORTAL' }, contractor.id, body);
          store.save();
          await emitEvent('tax.form_submitted', { contractorId: contractor.id, formType: result.taxForm.formType, status: result.taxStatus.status });
          return sendJson(res, 200, { contractor: sanitizeContractorForPortal(contractor), taxStatus: result.taxStatus });
        }

        if (method === 'POST' && pathname === '/api/portal/me/invoices') {
          const body = await readJsonBody(req);
          if (body.contractorId && body.contractorId !== contractor.id) {
            return sendJson(res, 403, { error: 'CROSS_CONTRACTOR_FORBIDDEN' });
          }
          const result = ingestContractorInvoice(
            store.state,
            { id: `portal:${contractor.id}`, role: 'CONTRACTOR_PORTAL' },
            { ...body, contractorId: contractor.id, status: 'PENDING_APPROVAL' }
          );
          store.save();
          await emitEvent('invoice.submitted_portal', { invoiceId: result.invoice.id, contractorId: contractor.id });
          return sendJson(res, 201, result);
        }

        if (method === 'POST' && pathname === '/api/portal/me/disputes') {
          const body = await readJsonBody(req);
          if (body.contractorId && body.contractorId !== contractor.id) {
            return sendJson(res, 403, { error: 'CROSS_CONTRACTOR_FORBIDDEN' });
          }
          const dispute = openContractorDispute(
            store.state,
            { id: `portal:${contractor.id}`, role: 'CONTRACTOR_PORTAL' },
            { ...body, contractorId: contractor.id }
          );
          store.save();
          await emitEvent('dispute.opened', { disputeId: dispute.id, contractorId: contractor.id });
          return sendJson(res, 201, { dispute });
        }
      }

      // --- Authenticated Internal Studio & Governance API ---
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req);
        return sendJson(res, 200, buildPortfolioOverview(actor));
      }

      // Contractors CRUD & Scoped Isolation
      if (method === 'GET' && pathname === '/api/contractors') {
        const actor = requireAuth(req);
        const list = (store.state.contractors || [])
          .filter((c) => canAccessContractor(actor, c))
          .map((c) => ({ ...c, taxStatus: getContractorTaxStatus(c) }));
        return sendJson(res, 200, { contractors: list });
      }

      if (method === 'POST' && pathname === '/api/contractors') {
        const actor = requireAuth(req, 'write:contractors');
        const body = await readJsonBody(req);
        const country = String(body.country || 'US').toUpperCase();
        if (actor.scopedCountries && actor.scopedCountries.length > 0 && !actor.scopedCountries.includes(country)) {
          return sendJson(res, 403, { error: 'COUNTRY_SCOPE_FORBIDDEN', message: `Cannot onboard contractor in ${country}` });
        }
        if (body.contractCheck) {
          const lint = lintContractorAgreement({ ...body.contractCheck, country });
          if (!lint.passed) {
            return sendJson(res, 409, { error: 'AGREEMENT_LINT_FAILED', lint });
          }
        }
        const contractor = {
          id: body.id || randomId('ctr'),
          legalName: String(body.legalName || '').trim(),
          email: String(body.email || '').trim(),
          country,
          entityType: String(body.entityType || 'INDIVIDUAL').toUpperCase(),
          isUsPerson: body.isUsPerson !== undefined ? Boolean(body.isUsPerson) : (country === 'US'),
          usSourcedServices: Boolean(body.usSourcedServices ?? (country === 'US')),
          defaultCurrency: String(body.defaultCurrency || (country === 'US' ? 'USD' : country === 'GB' ? 'GBP' : country === 'VN' ? 'VND' : 'EUR')).toUpperCase(),
          annualContractValueCents: Number(toBigIntCents(body.annualContractValueCents ?? 8000000, 'annualContractValueCents')),
          status: 'ACTIVE',
          taxForm: null,
          misclassRiskTier: 'UNSCORED',
          misclassScore: null,
          misclassDetermination: null,
          misclassCertified: false,
          latestAssessmentId: null,
          createdAt: new Date().toISOString(),
        };
        if (!contractor.legalName) return sendJson(res, 400, { error: 'LEGAL_NAME_REQUIRED' });
        store.state.contractors.push(contractor);
        appendAudit(store.state, actor, 'contractor.created', contractor.id, { legalName: contractor.legalName, country: contractor.country });
        store.save();
        await emitEvent('contractor.created', { contractorId: contractor.id, country: contractor.country });
        return sendJson(res, 201, { contractor: { ...contractor, taxStatus: getContractorTaxStatus(contractor) } });
      }

      const contractorMatch = pathname.match(/^\/api\/contractors\/([^/]+)$/);
      if (method === 'GET' && contractorMatch) {
        const actor = requireAuth(req);
        const contractor = (store.state.contractors || []).find((c) => c.id === contractorMatch[1]);
        if (!contractor) return sendJson(res, 404, { error: 'CONTRACTOR_NOT_FOUND' });
        requireContractorAccess(actor, contractor);
        return sendJson(res, 200, { contractor: { ...contractor, taxStatus: getContractorTaxStatus(contractor) } });
      }

      // Contract Linter & Misclassification Scorer / Certification
      if (method === 'POST' && pathname === '/api/misclass/lint-contract') {
        requireAuth(req);
        const body = await readJsonBody(req);
        const lint = lintContractorAgreement(body);
        return sendJson(res, lint.passed ? 200 : 409, { lint });
      }

      if (method === 'POST' && pathname === '/api/misclass/simulate') {
        requireAuth(req);
        const body = await readJsonBody(req);
        return sendJson(res, 200, { simulation: scoreMisclassification(body) });
      }

      if (method === 'GET' && pathname === '/api/misclass/assessments') {
        const actor = requireAuth(req);
        const list = (store.state.assessments || []).filter((a) => {
          const c = (store.state.contractors || []).find((x) => x.id === a.contractorId);
          return c ? canAccessContractor(actor, c) : true;
        });
        return sendJson(res, 200, { assessments: list });
      }

      if (method === 'POST' && pathname === '/api/misclass/assessments') {
        const actor = requireAuth(req, 'write:misclass');
        const body = await readJsonBody(req);
        const contractor = (store.state.contractors || []).find((c) => c.id === body.contractorId);
        if (!contractor) return sendJson(res, 404, { error: 'CONTRACTOR_NOT_FOUND' });
        requireContractorAccess(actor, contractor);
        const assessment = createMisclassAssessment(store.state, actor, body);
        store.save();
        await emitEvent('misclass.assessment_created', { assessmentId: assessment.id, contractorId: contractor.id, riskTier: assessment.riskTier });
        return sendJson(res, 201, { assessment });
      }

      const certAssessmentMatch = pathname.match(/^\/api\/misclass\/assessments\/([^/]+)\/certify$/);
      if (method === 'POST' && certAssessmentMatch) {
        const actor = requireAuth(req, 'certify:misclass');
        const body = await readJsonBody(req);
        const assessment = certifyMisclassAssessment(store.state, actor, certAssessmentMatch[1], body.decisionNote || '');
        store.save();
        await emitEvent('misclass.assessment_certified', { assessmentId: assessment.id, certId: assessment.certificate.certId });
        return sendJson(res, 200, { assessment });
      }

      // Tax Forms (W-9 / W-8BEN / W-8BEN-E) & 1099-NEC / 1042-S Engine
      const submitTaxMatch = pathname.match(/^\/api\/contractors\/([^/]+)\/tax-form$/);
      if (method === 'POST' && submitTaxMatch) {
        const actor = requireAuth(req, 'write:tax');
        const contractor = (store.state.contractors || []).find((c) => c.id === submitTaxMatch[1]);
        if (!contractor) return sendJson(res, 404, { error: 'CONTRACTOR_NOT_FOUND' });
        requireContractorAccess(actor, contractor);
        const body = await readJsonBody(req);
        const result = submitTaxForm(store.state, actor, contractor.id, body);
        store.save();
        await emitEvent('tax.form_submitted', { contractorId: contractor.id, formType: result.taxForm.formType, status: result.taxStatus.status });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/tax/calc-withholding') {
        const actor = requireAuth(req);
        const body = await readJsonBody(req);
        const contractor = (store.state.contractors || []).find((c) => c.id === body.contractorId);
        if (!contractor) return sendJson(res, 404, { error: 'CONTRACTOR_NOT_FOUND' });
        requireContractorAccess(actor, contractor);
        return sendJson(res, 200, calculateWithholding(contractor, body.grossUsdCents, body.referenceDateIso));
      }

      if (method === 'GET' && pathname === '/api/tax/1099-summary') {
        requireAuth(req);
        const yr = Number(parsedUrl.searchParams.get('taxYear') || store.state.organization.taxYear || 2026);
        return sendJson(res, 200, compute1099Summary(store.state, yr));
      }

      if (method === 'POST' && pathname === '/api/tax/filings') {
        const actor = requireAuth(req, 'write:tax');
        const body = await readJsonBody(req);
        const filing = prepareTaxFiling(store.state, actor, body);
        store.save();
        return sendJson(res, 201, { filing });
      }

      const certFilingMatch = pathname.match(/^\/api\/tax\/filings\/([^/]+)\/certify$/);
      if (method === 'POST' && certFilingMatch) {
        const actor = requireAuth(req, 'certify:1099');
        const filing = certifyTaxFiling(store.state, actor, certFilingMatch[1]);
        store.save();
        await emitEvent('tax.filing_certified', { filingId: filing.id, certId: filing.certificate.certId, form: filing.form });
        return sendJson(res, 200, { filing });
      }

      // Invoices, Payout Batches, Double-Entry JEs & ERP Payout Gate
      if (method === 'GET' && pathname === '/api/invoices') {
        const actor = requireAuth(req);
        const list = (store.state.invoices || []).filter((inv) => {
          const c = (store.state.contractors || []).find((x) => x.id === inv.contractorId);
          return c ? canAccessContractor(actor, c) : false;
        });
        return sendJson(res, 200, { invoices: list });
      }

      if (method === 'POST' && pathname === '/api/invoices') {
        const actor = requireAuth(req, 'write:invoices');
        const body = await readJsonBody(req);
        const contractor = (store.state.contractors || []).find((c) => c.id === body.contractorId);
        if (!contractor) return sendJson(res, 404, { error: 'CONTRACTOR_NOT_FOUND' });
        requireContractorAccess(actor, contractor);
        const result = ingestContractorInvoice(store.state, actor, body);
        store.save();
        if (!result.deduplicated) {
          await emitEvent('invoice.ingested', { invoiceId: result.invoice.id, contractorId: contractor.id, grossUsdCents: result.invoice.grossUsdCents });
        }
        return sendJson(res, result.deduplicated ? 200 : 201, result);
      }

      if (method === 'GET' && pathname === '/api/payouts/batches') {
        const actor = requireAuth(req);
        const visibleIds = new Set((store.state.contractors || []).filter((c) => canAccessContractor(actor, c)).map((c) => c.id));
        const batches = (store.state.payoutBatches || []).filter((b) => b.contractorIds.some((id) => visibleIds.has(id)));
        return sendJson(res, 200, { batches, journalEntries: store.state.journalEntries || [] });
      }

      if (method === 'POST' && pathname === '/api/payouts/batches') {
        const actor = requireAuth(req, 'write:payouts');
        const body = await readJsonBody(req);
        const batch = createPayoutBatch(store.state, actor, body);
        store.save();
        await emitEvent('payout.batch_drafted', { batchId: batch.id, period: batch.period, totalGrossUsdCents: batch.totalGrossUsdCents });
        return sendJson(res, 201, { batch });
      }

      const certBatchMatch = pathname.match(/^\/api\/payouts\/batches\/([^/]+)\/certify$/);
      if (method === 'POST' && certBatchMatch) {
        const actor = requireAuth(req, 'certify:payout');
        const batch = certifyPayoutBatch(store.state, actor, certBatchMatch[1]);
        store.save();
        await emitEvent('payout.batch_certified', { batchId: batch.id, certId: batch.certificate.certId, totalNetUsdCents: batch.totalNetUsdCents });
        return sendJson(res, 200, { batch });
      }

      if (method === 'GET' && pathname === '/api/payouts/gate') {
        const actor = requireAuth(req);
        const contractorId = parsedUrl.searchParams.get('contractorId');
        const period = parsedUrl.searchParams.get('period') || null;
        if (!contractorId) return sendJson(res, 400, { error: 'CONTRACTOR_ID_REQUIRED' });
        const contractor = (store.state.contractors || []).find((c) => c.id === contractorId);
        if (!contractor) return sendJson(res, 404, { error: 'CONTRACTOR_NOT_FOUND' });
        requireContractorAccess(actor, contractor);
        const gate = evaluateContractorPayoutGate(store.state, contractorId, period);
        return sendJson(res, gate.cleared ? 200 : 451, gate);
      }

      // Waivers, Disputes, Audit Freeze & Posture Radar
      if (method === 'GET' && pathname === '/api/waivers') {
        requireAuth(req);
        return sendJson(res, 200, { waivers: store.state.waivers || [] });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'write:misclass');
        const body = await readJsonBody(req);
        const waiver = createComplianceWaiver(store.state, actor, body);
        store.save();
        return sendJson(res, 201, { waiver });
      }

      const approveWaiverMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && approveWaiverMatch) {
        const actor = requireAuth(req, 'approve:waiver');
        const waiver = approveComplianceWaiver(store.state, actor, approveWaiverMatch[1]);
        store.save();
        await emitEvent('waiver.approved', { waiverId: waiver.id, certId: waiver.certificate.certId });
        return sendJson(res, 200, { waiver });
      }

      const revokeWaiverMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokeWaiverMatch) {
        const actor = requireAuth(req, 'approve:waiver');
        const body = await readJsonBody(req);
        const waiver = revokeComplianceWaiver(store.state, actor, revokeWaiverMatch[1], body.reason);
        store.save();
        return sendJson(res, 200, { waiver });
      }

      if (method === 'GET' && pathname === '/api/disputes') {
        requireAuth(req);
        return sendJson(res, 200, { disputes: store.state.disputes || [] });
      }

      if (method === 'POST' && pathname === '/api/disputes') {
        const actor = requireAuth(req, 'write:payouts');
        const body = await readJsonBody(req);
        const dispute = openContractorDispute(store.state, actor, body);
        store.save();
        return sendJson(res, 201, { dispute });
      }

      const resolveDisputeMatch = pathname.match(/^\/api\/disputes\/([^/]+)\/resolve$/);
      if (method === 'POST' && resolveDisputeMatch) {
        const actor = requireAuth(req, 'resolve:dispute');
        const body = await readJsonBody(req);
        const dispute = resolveContractorDispute(store.state, actor, resolveDisputeMatch[1], body.resolutionNote);
        store.save();
        return sendJson(res, 200, { dispute });
      }

      if (method === 'POST' && pathname === '/api/governance/audit-freeze') {
        const actor = requireAuth(req, '*');
        const body = await readJsonBody(req);
        store.state.globalAuditFreeze = {
          active: Boolean(body.active),
          reason: body.active ? String(body.reason || 'IRS / HMRC Regulatory Audit Freeze') : null,
          activatedBy: actor.id,
          activatedAt: new Date().toISOString(),
        };
        appendAudit(store.state, actor, 'governance.audit_freeze_updated', 'global', store.state.globalAuditFreeze);
        store.save();
        await emitEvent('governance.audit_freeze_updated', store.state.globalAuditFreeze);
        return sendJson(res, 200, { globalAuditFreeze: store.state.globalAuditFreeze });
      }

      if (method === 'POST' && pathname === '/api/radar/sweep') {
        const actor = requireAuth(req, 'write:radar');
        const body = await readJsonBody(req);
        const force = Boolean(body.force) && actor.role === 'ADMIN';
        const sweep = runComplianceRadarSweep(store.state, actor, { force, taxYear: body.taxYear });
        store.save();
        await emitEvent('radar.sweep_completed', { certId: sweep.certificate.certId, postureScore: sweep.postureScore });
        return sendJson(res, 200, { sweep });
      }

      // 7-Year AES-256-GCM Tax Vault
      if (method === 'GET' && pathname === '/api/vault/documents') {
        const actor = requireAuth(req);
        const vault = store.state.vault;
        const docs = ((vault && vault.documents) || [])
          .filter((d) => {
            const c = (store.state.contractors || []).find((x) => x.id === d.contractorId);
            return c ? canAccessContractor(actor, c) : true;
          })
          .map((d) => sanitizeVaultMeta(d, vault));
        return sendJson(res, 200, { activeKekId: vault.activeKekId, documents: docs });
      }

      if (method === 'POST' && pathname === '/api/vault/documents') {
        const actor = requireAuth(req, 'write:vault');
        const body = await readJsonBody(req);
        const contractor = (store.state.contractors || []).find((c) => c.id === body.contractorId);
        if (!contractor) return sendJson(res, 404, { error: 'CONTRACTOR_NOT_FOUND' });
        requireContractorAccess(actor, contractor);
        const doc = storeVaultDocument(store.state, actor, body);
        store.save();
        return sendJson(res, 201, { document: doc });
      }

      const decryptMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/decrypt$/);
      if (method === 'GET' && decryptMatch) {
        const actor = requireAuth(req, 'read:vault');
        const docRec = (store.state.vault.documents || []).find((d) => d.id === decryptMatch[1]);
        if (docRec) {
          const contractor = (store.state.contractors || []).find((c) => c.id === docRec.contractorId);
          if (contractor) requireContractorAccess(actor, contractor);
        }
        const doc = decryptVaultDocument(store.state, actor, decryptMatch[1]);
        store.save();
        return sendJson(res, 200, { document: doc });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, '*');
        const result = rotateVaultKek(store.state, actor);
        store.save();
        return sendJson(res, 200, result);
      }

      const holdMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && holdMatch) {
        const actor = requireAuth(req, '*');
        const body = await readJsonBody(req);
        const doc = setLegalHold(store.state, actor, holdMatch[1], body.legalHold, body.reason);
        store.save();
        return sendJson(res, 200, { document: doc });
      }

      const shredMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/shred$/);
      if (method === 'POST' && shredMatch) {
        const actor = requireAuth(req, '*');
        const body = await readJsonBody(req);
        const doc = shredVaultDocument(store.state, actor, shredMatch[1], body.reason);
        store.save();
        return sendJson(res, 200, { document: doc });
      }

      // Portal Admin Management (Create Invite & Instant JTI Revocation)
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requireAuth(req, 'write:portal');
        const list = (store.state.portalInvites || []).map((i) => ({
          id: i.id,
          inviteCode: i.inviteCode,
          contractorId: i.contractorId,
          contractorName: i.contractorName,
          active: i.active,
          createdAt: i.createdAt,
        }));
        return sendJson(res, 200, { invites: list });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'write:portal');
        const body = await readJsonBody(req);
        const contractor = (store.state.contractors || []).find((c) => c.id === body.contractorId);
        if (!contractor) return sendJson(res, 404, { error: 'CONTRACTOR_NOT_FOUND' });
        const pin = String(body.pin || '629184').trim();
        const invite = {
          id: randomId('pinv'),
          inviteCode: String(body.inviteCode || `PF-${contractor.id.slice(-4).toUpperCase()}-${Date.now().toString().slice(-4)}`),
          contractorId: contractor.id,
          contractorName: contractor.legalName,
          pinHash: hashPin(pin),
          active: true,
          createdBy: actor.id,
          createdAt: new Date().toISOString(),
        };
        store.state.portalInvites.unshift(invite);
        appendAudit(store.state, actor, 'portal.invite_created', invite.id, { contractorId: contractor.id, inviteCode: invite.inviteCode });
        store.save();
        return sendJson(res, 201, { invite: { id: invite.id, inviteCode: invite.inviteCode, contractorId: invite.contractorId, active: true } });
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        const actor = requireAuth(req, 'write:portal');
        const body = await readJsonBody(req);
        const jti = String(body.jti || '').trim();
        if (!jti) return sendJson(res, 400, { error: 'JTI_REQUIRED' });
        if (!store.state.revokedPortalJtis) store.state.revokedPortalJtis = {};
        store.state.revokedPortalJtis[jti] = { revokedBy: actor.id, revokedAt: new Date().toISOString() };
        appendAudit(store.state, actor, 'portal.token_revoked', jti, {});
        store.save();
        return sendJson(res, 200, { revoked: true, jti });
      }

      // Ed25519 JWKS Rotation & Certificate Verification
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, '*');
        const fresh = rotateSigningKeys(store.state);
        appendAudit(store.state, actor, 'keys.ed25519_rotated', fresh.kid, {});
        store.save();
        return sendJson(res, 200, { newKid: fresh.kid, jwks: getPublicJwks(store.state) });
      }

      if (method === 'POST' && pathname === '/api/certs/verify') {
        requireAuth(req);
        const body = await readJsonBody(req);
        const check = verifyCertificateToken(body.token, getPublicJwks(store.state), body.expectedPrefix || null);
        return sendJson(res, check.valid ? 200 : 422, check);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, '*');
        return sendJson(res, 200, {
          webhooks: store.state.webhooks || [],
          deliveries: store.state.webhookDeliveries || [],
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, '*');
        const body = await readJsonBody(req);
        const webhook = createWebhookEndpoint(store.state, actor, body, { allowLocalhost: allowLocalhostWebhooks });
        store.save();
        return sendJson(res, 201, { webhook });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, '*');
        const webhook = rotateWebhookSecret(store.state, actor, whRotateMatch[1]);
        store.save();
        return sendJson(res, 200, { webhook });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(req, '*');
        const delivery = await replayDelivery(store.state, actor, whReplayMatch[1], { allowLocalhost: allowLocalhostWebhooks });
        store.save();
        return sendJson(res, 200, { delivery });
      }

      // Exports (Raw Wire-Byte UTF-8 BOM CSVs & Printable A4 HTML Dossier)
      if (method === 'GET' && pathname === '/api/exports/contractors.csv') {
        const actor = requireAuth(req, 'read:exports');
        const visible = (store.state.contractors || []).filter((c) => canAccessContractor(actor, c));
        const buf = exportContractorsCsv(store.state, visible);
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, { 'Content-Disposition': 'attachment; filename="contractors.csv"' });
      }

      if (method === 'GET' && pathname === '/api/exports/payouts.csv') {
        const actor = requireAuth(req, 'read:exports');
        const visibleIds = new Set((store.state.contractors || []).filter((c) => canAccessContractor(actor, c)).map((c) => c.id));
        const visibleInv = (store.state.invoices || []).filter((i) => visibleIds.has(i.contractorId));
        const buf = exportPayoutsCsv(store.state, visibleInv);
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, { 'Content-Disposition': 'attachment; filename="payouts.csv"' });
      }

      if (method === 'GET' && pathname === '/api/exports/1099-nec.csv') {
        requireAuth(req, 'read:exports');
        const yr = Number(parsedUrl.searchParams.get('taxYear') || store.state.organization.taxYear || 2026);
        const buf = export1099NecCsv(store.state, yr);
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, { 'Content-Disposition': `attachment; filename="1099-nec-${yr}.csv"` });
      }

      if (method === 'GET' && pathname === '/api/exports/withholding-je.csv') {
        requireAuth(req, 'read:exports');
        const buf = exportWithholdingJeCsv(store.state);
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, { 'Content-Disposition': 'attachment; filename="withholding-je.csv"' });
      }

      if (method === 'GET' && pathname === '/api/exports/audit-dossier.html') {
        requireAuth(req, 'read:exports');
        const yr = Number(parsedUrl.searchParams.get('taxYear') || store.state.organization.taxYear || 2026);
        const html = renderAuditDossierHtml(store.state, yr);
        return sendBuffer(res, 200, 'text/html; charset=utf-8', Buffer.from(html, 'utf8'));
      }

      // Audit Chain Verification
      if (method === 'GET' && pathname === '/api/audit') {
        requireAuth(req, 'read:audit');
        const verification = verifyAuditChain(store.state.auditLog || []);
        return sendJson(res, 200, { verification, entries: (store.state.auditLog || []).slice(-100).reverse() });
      }

      return sendJson(res, 404, { error: 'ROUTE_NOT_FOUND', method, pathname });
    } catch (err) {
      const status = err.status || 500;
      const code = err.code || 'INTERNAL_ERROR';
      return sendJson(res, status, { error: code, message: err.message, details: err.details || undefined });
    }
  });

  return { server, store, sseHub };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3079);
  const host = process.env.HOST || '127.0.0.1';
  const { server } = createApp({
    dataPath: process.env.PAYROLLFORGE_DATA || path.join(__dirname, '..', 'data', 'payrollforge-state.json'),
    allowLocalhostWebhooks: process.env.ALLOW_LOCALHOST_WEBHOOKS === '1',
  });
  server.listen(port, host, () => {
    console.log(`PayrollForge v1.0.0 listening on http://${host}:${port}`);
  });
}

module.exports = { createApp };
