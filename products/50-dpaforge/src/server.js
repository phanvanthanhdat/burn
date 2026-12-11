'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const {
  sanitizeObject,
  hashPin,
  verifyPin,
  signToken,
  verifyToken,
  verifyEd25519Certificate,
  buildJwks,
  normalizeSlug
} = require('./security');
const { DPAStore } = require('./store');
const { SseHub } = require('./sse-hub');
const {
  createTemplate,
  createAgreement,
  sendAgreementToCustomer,
  recordCustomerSignature,
  counterSignAndExecuteDpa,
  updateTomsCatalog
} = require('./dpa-engine');
const {
  registerSubprocessor,
  publishSubprocessorNotice,
  fileCustomerObjection,
  resolveCustomerObjection,
  evaluateSubprocessorActivationReadiness,
  activateSubprocessor,
  addSubscriber
} = require('./subprocessor-engine');
const {
  requestRedlineWaiver,
  decideRedlineWaiver,
  evaluateDealComplianceGate
} = require('./gate-engine');
const {
  computeWorkspaceReadiness,
  runComplianceSweep,
  issueWorkspacePostureCertificate
} = require('./radar-engine');
const {
  storeVaultDocument,
  decryptVaultDocument,
  rotateVaultKey
} = require('./vault-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  deliverToHook,
  emitWebhookEvent
} = require('./webhook-engine');
const {
  exportAgreementsCsv,
  exportSubprocessorsCsv,
  exportObjectionsAndWaiversCsv,
  exportAuditCsv,
  renderSubprocessorNoticeMarkdown,
  renderLegalDpaA4Html,
  renderExecutiveCompliancePackA4Html
} = require('./exporters');
const { seedDemoWorkspace } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 5 * 1024 * 1024;

const STRICT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

const PRINT_DOC_CSP =
  "default-src 'self'; script-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'";

function setSecurityHeaders(res, csp = STRICT_CSP) {
  res.setHeader('Content-Security-Policy', csp);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
}

function sendJson(res, status, payload) {
  setSecurityHeaders(res);
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body)
  });
  res.end(body);
}

function sendText(res, status, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}, csp = STRICT_CSP) {
  setSecurityHeaders(res, csp);
  const buf = Buffer.from(String(text), 'utf8');
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...extraHeaders
  });
  res.end(buf);
}

function sendStaticFile(res, filename, contentType) {
  const fullPath = path.join(PUBLIC_DIR, filename);
  if (!fs.existsSync(fullPath)) {
    return sendJson(res, 404, { error: 'Static asset not found', code: 'ASSET_NOT_FOUND' });
  }
  const content = fs.readFileSync(fullPath);
  setSecurityHeaders(res);
  if (filename === 'widget.js') {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
  }
  res.writeHead(200, {
    'Content-Type': contentType,
    'Content-Length': content.length
  });
  res.end(content);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject({ status: 413, code: 'PAYLOAD_TOO_LARGE', error: 'Request payload exceeds 5MB limit' });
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
        resolve(sanitizeObject(parsed));
      } catch {
        reject({ status: 400, code: 'INVALID_JSON', error: 'Malformed JSON body' });
      }
    });
    req.on('error', () => {
      reject({ status: 400, code: 'BODY_READ_ERROR', error: 'Failed to read request body' });
    });
  });
}

function extractApiKey(req, urlObj) {
  const auth = req.headers.authorization || '';
  if (auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  if (req.headers['x-api-key']) {
    return String(req.headers['x-api-key']).trim();
  }
  const qKey = urlObj.searchParams.get('api_key');
  if (qKey) return qKey.trim();
  return null;
}

function requireRoles(authKey, allowedRoles) {
  if (!authKey) {
    return { ok: false, status: 401, code: 'UNAUTHORIZED', error: 'Valid API key required' };
  }
  if (allowedRoles && !allowedRoles.includes(authKey.role)) {
    return {
      ok: false,
      status: 403,
      code: 'FORBIDDEN_ROLE',
      error: `Role "${authKey.role}" is not permitted for this action (requires: ${allowedRoles.join(', ')})`
    };
  }
  return { ok: true };
}

function isCustomerAllowed(authKey, customerSlug) {
  if (!authKey || !Array.isArray(authKey.allowedCustomerSlugs) || authKey.allowedCustomerSlugs.length === 0) {
    return true;
  }
  return authKey.allowedCustomerSlugs.includes(String(customerSlug || '').toLowerCase());
}

function buildPortalView(store, portalRecord, agreement) {
  const activeSubprocessors = store.state.subprocessors
    .filter((s) => s.status === 'active')
    .map((s) => ({
      id: s.id,
      name: s.name,
      legalEntity: s.legalEntity,
      country: s.country,
      purpose: s.purpose,
      transferMechanism: s.transferMechanism,
      securityCertifications: s.securityCertifications
    }));

  const openNotices = store.state.subprocessorNotices
    .filter((n) => n.status === 'open_notice_window')
    .map((n) => ({
      id: n.id,
      subprocessorId: n.subprocessorId,
      subprocessorName: n.subprocessorName,
      changeType: n.changeType,
      summary: n.summary,
      noticeWindowDays: n.noticeWindowDays,
      publishedAt: n.publishedAt,
      effectiveAt: n.effectiveAt
    }));

  const customerObjections = store.state.objections
    .filter((o) => o.customerSlug === agreement.customerSlug)
    .map((o) => ({
      id: o.id,
      subprocessorId: o.subprocessorId,
      subprocessorName: o.subprocessorName,
      status: o.status,
      reason: o.reason,
      proposedMitigation: o.proposedMitigation,
      resolutionOutcome: o.resolutionOutcome,
      resolutionNotes: o.resolutionNotes,
      resolutionCertId: o.resolutionCertId,
      createdAt: o.createdAt,
      resolvedAt: o.resolvedAt
    }));

  return {
    portalId: portalRecord.id,
    expiresAt: portalRecord.expiresAt,
    processor: {
      legalName: store.state.workspace.processorLegalName,
      address: store.state.workspace.processorAddress,
      dpoName: store.state.workspace.dpoName,
      dpoEmail: store.state.workspace.dpoEmail
    },
    agreement: {
      id: agreement.id,
      referenceCode: agreement.referenceCode,
      customerSlug: agreement.customerSlug,
      customerLegalName: agreement.customerLegalName,
      customerRole: agreement.customerRole,
      status: agreement.status,
      jurisdictions: agreement.jurisdictions,
      transferMechanisms: agreement.transferProfile.mechanisms,
      sccModule: agreement.transferProfile.sccModule,
      templateName: agreement.templateName,
      templateVersion: agreement.templateVersion,
      documentSha256: agreement.documentSha256,
      renderedLegalText: agreement.renderedLegalText,
      annexes: agreement.annexes,
      redlineRiskTier: agreement.redlineEvaluation.riskTier,
      redlineFindings: agreement.redlineEvaluation.findings,
      customerSignature: agreement.customerSignature,
      processorSignature: agreement.processorSignature,
      executedAt: agreement.executedAt,
      expiresAt: agreement.expiresAt,
      executionCertId: agreement.executionCertId,
      executionCertToken: agreement.executionCertToken
    },
    activeSubprocessors,
    openNotices,
    customerObjections
  };
}

function createServer(options = {}) {
  const dataFile = options.dataFile !== undefined ? options.dataFile : null;
  const allowLocalTestWebhooks = Boolean(options.allowLocalTestWebhooks);
  const store = new DPAStore(dataFile);
  const sseHub = new SseHub();

  let seedInfo = null;
  if (options.seed !== false) {
    seedInfo = seedDemoWorkspace(store);
  }

  function dispatchAsyncEvent(eventType, payload) {
    sseHub.broadcast(eventType, payload);
    emitWebhookEvent(store, eventType, payload, { allowLocalTestWebhooks }).catch(() => {
      // Delivery failures are logged in webhookDeliveries
    });
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();

    try {
      // Static assets & UI
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return sendStaticFile(res, 'index.html', 'text/html; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/styles.css') {
        return sendStaticFile(res, 'styles.css', 'text/css; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/app.js') {
        return sendStaticFile(res, 'app.js', 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/portal.js') {
        return sendStaticFile(res, 'portal.js', 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/widget.js') {
        return sendStaticFile(res, 'widget.js', 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname.startsWith('/portal/')) {
        return sendStaticFile(res, 'portal.html', 'text/html; charset=utf-8');
      }

      // Public endpoints
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          product: 'DPAForge',
          version: '1.0.0',
          workspaceId: store.state.workspace.id,
          activeKid: store.state.signingKeys.activeKid,
          timestamp: new Date().toISOString()
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        const jwks = buildJwks(store.state.signingKeys.keys);
        res.setHeader('Access-Control-Allow-Origin', '*');
        return sendJson(res, 200, jwks);
      }

      if (method === 'GET' && pathname === '/public/subprocessors.json') {
        const active = store.state.subprocessors
          .filter((s) => s.status === 'active')
          .map((s) => ({
            id: s.id,
            slug: s.slug,
            name: s.name,
            legalEntity: s.legalEntity,
            country: s.country,
            adequacyStatus: s.adequacyStatus,
            purpose: s.purpose,
            dataCategories: s.dataCategories,
            transferMechanism: s.transferMechanism,
            securityCertifications: s.securityCertifications,
            activatedAt: s.activatedAt
          }));
        const upcoming = store.state.subprocessorNotices
          .filter((n) => n.status === 'open_notice_window')
          .map((n) => ({
            noticeId: n.id,
            subprocessorName: n.subprocessorName,
            changeType: n.changeType,
            summary: n.summary,
            noticeWindowDays: n.noticeWindowDays,
            publishedAt: n.publishedAt,
            effectiveAt: n.effectiveAt
          }));
        res.setHeader('Access-Control-Allow-Origin', '*');
        return sendJson(res, 200, {
          processorLegalName: store.state.workspace.processorLegalName,
          dpoEmail: store.state.workspace.dpoEmail,
          defaultNoticeDays: store.state.workspace.defaultSubprocessorNoticeDays,
          updatedAt: new Date().toISOString(),
          activeSubprocessors: active,
          upcomingNotices: upcoming
        });
      }

      if (method === 'GET' && pathname === '/public/widget-data') {
        const readiness = computeWorkspaceReadiness(store);
        const audit = store.verifyAuditChain();
        res.setHeader('Access-Control-Allow-Origin', '*');
        return sendJson(res, 200, {
          processorLegalName: store.state.workspace.processorLegalName,
          readinessScore: readiness.score,
          readinessGrade: readiness.grade,
          activeSubprocessors: readiness.metrics.activeSubprocessorCount,
          executedDpas: readiness.metrics.executedAgreements,
          defaultNoticeDays: store.state.workspace.defaultSubprocessorNoticeDays,
          frameworks: ['GDPR Art. 28', 'EU 2021 SCC', 'UK IDTA', 'CCPA/CPRA', 'VN PDPD'],
          auditChainVerified: audit.valid
        });
      }

      if (method === 'POST' && pathname === '/public/subprocessors/subscribe') {
        const body = await readJsonBody(req);
        const out = addSubscriber(store, { ...body, source: 'public_trust_page' }, body.email || 'public-subscriber');
        if (out.error) return sendJson(res, out.status || 400, out);
        dispatchAsyncEvent('subprocessor.subscriber_added', { email: out.subscriber.email, customerSlug: out.subscriber.customerSlug });
        return sendJson(res, 201, out);
      }

      if (method === 'POST' && pathname === '/api/v1/certificates/verify') {
        const body = await readJsonBody(req);
        const jwks = buildJwks(store.state.signingKeys.keys);
        const result = verifyEd25519Certificate(body.token, jwks, body.expectedType || null);
        return sendJson(res, result.valid ? 200 : 400, result);
      }

      // Zero-Leakage PIN-Gated Customer Privacy Counter-Sign Portal API
      const portalMatch = /^\/api\/v1\/portal\/([^/]+)(?:\/(unlock|sign|objections|dpa\.html))?$/.exec(pathname);
      if (portalMatch) {
        const token = decodeURIComponent(portalMatch[1]);
        const action = portalMatch[2] || 'get';
        const verified = verifyToken(
          token,
          store.state.workspace.portalSigningSecret,
          store.state.revokedJtis,
          'DPCP1'
        );
        if (!verified.valid) {
          return sendJson(res, 401, { error: verified.error, code: verified.code });
        }
        const portalRecord = store.state.portals.find((p) => p.jti === verified.payload.jti);
        if (!portalRecord || portalRecord.revoked) {
          return sendJson(res, 401, { error: 'Portal link has been revoked', code: 'PORTAL_REVOKED' });
        }
        const agreement = store.state.agreements.find((a) => a.id === verified.payload.agreementId);
        if (!agreement) {
          return sendJson(res, 404, { error: 'Linked DPA agreement not found', code: 'DPA_NOT_FOUND' });
        }

        const headerPin = req.headers['x-portal-pin'] || urlObj.searchParams.get('pin') || '';
        const checkPinOrFail = (pinCandidate) => {
          if (!portalRecord.pinRequired) return true;
          return verifyPin(pinCandidate, portalRecord.pinHash);
        };

        if (method === 'GET' && action === 'get') {
          if (portalRecord.pinRequired && !checkPinOrFail(headerPin)) {
            return sendJson(res, 200, {
              locked: true,
              pinRequired: true,
              customerLegalName: agreement.customerLegalName,
              referenceCode: agreement.referenceCode,
              processorLegalName: store.state.workspace.processorLegalName,
              expiresAt: portalRecord.expiresAt
            });
          }
          return sendJson(res, 200, {
            locked: false,
            pinRequired: portalRecord.pinRequired,
            ...buildPortalView(store, portalRecord, agreement)
          });
        }

        if (method === 'POST' && action === 'unlock') {
          const body = await readJsonBody(req);
          if (!checkPinOrFail(body.pin || headerPin)) {
            return sendJson(res, 403, { error: 'Invalid portal PIN', code: 'PORTAL_PIN_INVALID' });
          }
          return sendJson(res, 200, {
            locked: false,
            ...buildPortalView(store, portalRecord, agreement)
          });
        }

        if (method === 'POST' && action === 'sign') {
          const body = await readJsonBody(req);
          if (!checkPinOrFail(body.pin || headerPin)) {
            return sendJson(res, 403, { error: 'Valid portal PIN required to execute DPA', code: 'PORTAL_PIN_INVALID' });
          }
          const out = recordCustomerSignature(
            store,
            agreement.id,
            {
              signerName: body.signerName,
              signerTitle: body.signerTitle,
              signerEmail: body.signerEmail || agreement.customerContactEmail,
              acceptedSubprocessors: body.acceptedSubprocessors !== false,
              ipAddress: req.socket.remoteAddress || 'portal'
            },
            body.signerEmail || agreement.customerContactEmail
          );
          if (out.error) return sendJson(res, out.status || 400, out);
          dispatchAsyncEvent('dpa.customer_signed', {
            agreementId: agreement.id,
            customerSlug: agreement.customerSlug,
            signerEmail: out.agreement.customerSignature.signerEmail
          });
          return sendJson(res, 200, {
            signed: true,
            ...buildPortalView(store, portalRecord, out.agreement)
          });
        }

        if (method === 'POST' && action === 'objections') {
          const body = await readJsonBody(req);
          if (!checkPinOrFail(body.pin || headerPin)) {
            return sendJson(res, 403, { error: 'Valid portal PIN required to file objection', code: 'PORTAL_PIN_INVALID' });
          }
          const out = fileCustomerObjection(
            store,
            {
              subprocessorId: body.subprocessorId,
              subprocessorSlug: body.subprocessorSlug,
              customerSlug: agreement.customerSlug,
              agreementId: agreement.id,
              filedByEmail: body.filedByEmail || agreement.customerContactEmail,
              reason: body.reason,
              proposedMitigation: body.proposedMitigation
            },
            body.filedByEmail || agreement.customerContactEmail
          );
          if (out.error) return sendJson(res, out.status || 400, out);
          dispatchAsyncEvent('subprocessor.objection_filed', {
            objectionId: out.objection.id,
            subprocessorId: out.objection.subprocessorId,
            customerSlug: agreement.customerSlug
          });
          return sendJson(res, 201, out);
        }

        if (method === 'GET' && action === 'dpa.html') {
          if (!checkPinOrFail(headerPin)) {
            return sendJson(res, 403, { error: 'Valid portal PIN required to view legal DPA document', code: 'PORTAL_PIN_INVALID' });
          }
          const html = renderLegalDpaA4Html(store, agreement);
          return sendText(res, 200, html, 'text/html; charset=utf-8', {}, PRINT_DOC_CSP);
        }
      }

      // All remaining /api/v1/* endpoints require valid API key
      if (!pathname.startsWith('/api/v1/')) {
        return sendJson(res, 404, { error: 'Route not found', code: 'NOT_FOUND' });
      }

      const rawApiKey = extractApiKey(req, urlObj);
      const authKey = store.authenticateApiKey(rawApiKey);
      if (!authKey) {
        return sendJson(res, 401, { error: 'Valid API key required', code: 'UNAUTHORIZED' });
      }
      const actor = `${authKey.name} (${authKey.role})`;

      // SSE Live Events Stream
      if (method === 'GET' && pathname === '/api/v1/events/stream') {
        sseHub.addClient(res, { keyId: authKey.id, role: authKey.role });
        return;
      }

      // Workspace Overview & Settings
      if (method === 'GET' && pathname === '/api/v1/workspace') {
        const readiness = computeWorkspaceReadiness(store);
        const auditChain = store.verifyAuditChain();
        const { portalSigningSecret, ...safeWorkspace } = store.state.workspace;
        return sendJson(res, 200, {
          workspace: safeWorkspace,
          readiness,
          auditChain,
          activeKid: store.state.signingKeys.activeKid,
          activeVaultKeyId: store.state.vaultKeys.activeKeyId,
          auth: {
            keyId: authKey.id,
            name: authKey.name,
            role: authKey.role,
            allowedCustomerSlugs: authKey.allowedCustomerSlugs
          }
        });
      }

      if (method === 'PATCH' && pathname === '/api/v1/workspace') {
        const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel']);
        if (!g.ok) return sendJson(res, g.status, g);
        const body = await readJsonBody(req);
        const editable = [
          'name',
          'processorLegalName',
          'processorJurisdiction',
          'processorAddress',
          'dpoName',
          'dpoEmail',
          'euRepresentative',
          'ukRepresentative',
          'defaultSubprocessorNoticeDays',
          'minSubprocessorNoticeDays',
          'standardBreachNoticeHours',
          'standardDeletionSlaDays',
          'standardLiabilityCapMultiplier',
          'requireDualControlOnHighRedline'
        ];
        for (const field of editable) {
          if (body[field] !== undefined) {
            store.state.workspace[field] = body[field];
          }
        }
        store.appendAudit({
          action: 'workspace.updated',
          actor,
          resourceType: 'workspace',
          resourceId: store.state.workspace.id,
          details: { updatedFields: editable.filter((f) => body[f] !== undefined) }
        });
        store.save();
        const { portalSigningSecret, ...safeWorkspace } = store.state.workspace;
        return sendJson(res, 200, { workspace: safeWorkspace });
      }

      // TOMs Catalog (Annex II)
      if (method === 'GET' && pathname === '/api/v1/toms') {
        return sendJson(res, 200, { tomsCatalog: store.state.tomsCatalog });
      }

      if (method === 'PUT' && pathname === '/api/v1/toms') {
        const g = requireRoles(authKey, ['admin', 'dpo', 'security_lead']);
        if (!g.ok) return sendJson(res, g.status, g);
        const body = await readJsonBody(req);
        const out = updateTomsCatalog(store, body.controls, actor);
        if (out.error) return sendJson(res, out.status || 400, out);
        dispatchAsyncEvent('toms.updated', { controlCount: out.tomsCatalog.length, tomsHash: out.tomsHash });
        return sendJson(res, 200, out);
      }

      // DPA Templates
      if (method === 'GET' && pathname === '/api/v1/templates') {
        return sendJson(res, 200, { templates: store.state.templates });
      }

      if (method === 'POST' && pathname === '/api/v1/templates') {
        const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel']);
        if (!g.ok) return sendJson(res, g.status, g);
        const body = await readJsonBody(req);
        const out = createTemplate(store, body, actor);
        if (out.error) return sendJson(res, out.status || 400, out);
        return sendJson(res, 201, out);
      }

      // DPA Agreements
      if (method === 'GET' && pathname === '/api/v1/agreements') {
        const statusFilter = urlObj.searchParams.get('status');
        const slugFilter = urlObj.searchParams.get('customerSlug');
        let items = store.state.agreements.filter((a) => isCustomerAllowed(authKey, a.customerSlug));
        if (statusFilter) items = items.filter((a) => a.status === statusFilter);
        if (slugFilter) items = items.filter((a) => a.customerSlug === normalizeSlug(slugFilter));
        return sendJson(res, 200, { agreements: items });
      }

      if (method === 'POST' && pathname === '/api/v1/agreements') {
        const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel', 'revops']);
        if (!g.ok) return sendJson(res, g.status, g);
        const body = await readJsonBody(req);
        const candidateSlug = normalizeSlug(body.customerSlug || body.customerLegalName || '');
        if (candidateSlug && !isCustomerAllowed(authKey, candidateSlug)) {
          return sendJson(res, 403, { error: 'API key scope forbids this customerSlug', code: 'SCOPE_FORBIDDEN' });
        }
        const out = createAgreement(store, body, actor);
        if (out.error) return sendJson(res, out.status || 400, out);
        dispatchAsyncEvent('dpa.created', {
          agreementId: out.agreement.id,
          customerSlug: out.agreement.customerSlug,
          riskTier: out.agreement.redlineEvaluation.riskTier
        });
        return sendJson(res, 201, out);
      }

      const dpaMatch = /^\/api\/v1\/agreements\/([^/]+)(?:\/(send|customer-sign|countersign|dpa\.html))?$/.exec(pathname);
      if (dpaMatch) {
        const agreementId = decodeURIComponent(dpaMatch[1]);
        const subAction = dpaMatch[2] || 'get';
        const agreement = store.state.agreements.find((a) => a.id === agreementId || a.referenceCode === agreementId);
        if (!agreement) {
          return sendJson(res, 404, { error: 'Agreement not found', code: 'DPA_NOT_FOUND' });
        }
        if (!isCustomerAllowed(authKey, agreement.customerSlug)) {
          return sendJson(res, 403, { error: 'API key scope forbids accessing this customer DPA', code: 'SCOPE_FORBIDDEN' });
        }

        if (method === 'GET' && subAction === 'get') {
          return sendJson(res, 200, { agreement });
        }

        if (method === 'GET' && subAction === 'dpa.html') {
          const html = renderLegalDpaA4Html(store, agreement);
          return sendText(res, 200, html, 'text/html; charset=utf-8', {}, PRINT_DOC_CSP);
        }

        if (method === 'POST' && subAction === 'send') {
          const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel', 'revops']);
          if (!g.ok) return sendJson(res, g.status, g);
          const out = sendAgreementToCustomer(store, agreement.id, actor);
          if (out.error) return sendJson(res, out.status || 400, out);
          dispatchAsyncEvent('dpa.sent_to_customer', { agreementId: agreement.id, customerSlug: agreement.customerSlug });
          return sendJson(res, 200, out);
        }

        if (method === 'POST' && subAction === 'customer-sign') {
          const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel', 'revops']);
          if (!g.ok) return sendJson(res, g.status, g);
          const body = await readJsonBody(req);
          const out = recordCustomerSignature(store, agreement.id, body, actor);
          if (out.error) return sendJson(res, out.status || 400, out);
          dispatchAsyncEvent('dpa.customer_signed', { agreementId: agreement.id, customerSlug: agreement.customerSlug });
          return sendJson(res, 200, out);
        }

        if (method === 'POST' && subAction === 'countersign') {
          const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel']);
          if (!g.ok) return sendJson(res, g.status, g);
          const body = await readJsonBody(req);
          const out = counterSignAndExecuteDpa(store, agreement.id, body, actor, authKey.role);
          if (out.error) return sendJson(res, out.status || 400, out);
          dispatchAsyncEvent('dpa.executed', {
            agreementId: agreement.id,
            customerSlug: agreement.customerSlug,
            certId: out.certificate.certId
          });
          return sendJson(res, 200, out);
        }
      }

      // Subprocessors & 30-Day Statutory Change Notices
      if (method === 'GET' && pathname === '/api/v1/subprocessors') {
        const list = store.state.subprocessors.map((s) => ({
          ...s,
          activationReadiness: evaluateSubprocessorActivationReadiness(store, s.id)
        }));
        return sendJson(res, 200, { subprocessors: list });
      }

      if (method === 'POST' && pathname === '/api/v1/subprocessors') {
        const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel', 'security_lead']);
        if (!g.ok) return sendJson(res, g.status, g);
        const body = await readJsonBody(req);
        const out = registerSubprocessor(store, body, actor);
        if (out.error) return sendJson(res, out.status || 400, out);
        dispatchAsyncEvent('subprocessor.registered', { subprocessorId: out.subprocessor.id, name: out.subprocessor.name });
        return sendJson(res, 201, out);
      }

      const subpMatch = /^\/api\/v1\/subprocessors\/([^/]+)\/(notices|readiness|activate)$/.exec(pathname);
      if (subpMatch) {
        const subId = decodeURIComponent(subpMatch[1]);
        const subAction = subpMatch[2];

        if (method === 'GET' && subAction === 'readiness') {
          const evaluateAt = urlObj.searchParams.get('evaluateAt');
          const nowMs = evaluateAt ? Date.parse(evaluateAt) : Date.now();
          const check = evaluateSubprocessorActivationReadiness(store, subId, Number.isNaN(nowMs) ? Date.now() : nowMs);
          if (!check.found) return sendJson(res, 404, { error: check.error, code: check.code });
          return sendJson(res, 200, check);
        }

        if (method === 'POST' && subAction === 'notices') {
          const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel']);
          if (!g.ok) return sendJson(res, g.status, g);
          const body = await readJsonBody(req);
          const out = publishSubprocessorNotice(store, subId, body, actor);
          if (out.error) return sendJson(res, out.status || 400, out);
          dispatchAsyncEvent('subprocessor.notice_published', {
            noticeId: out.notice.id,
            subprocessorId: out.subprocessor.id,
            effectiveAt: out.notice.effectiveAt
          });
          return sendJson(res, 201, out);
        }

        if (method === 'POST' && subAction === 'activate') {
          const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel']);
          if (!g.ok) return sendJson(res, g.status, g);
          const body = await readJsonBody(req);
          const out = activateSubprocessor(store, subId, body, actor, authKey.role);
          if (out.error) return sendJson(res, out.status || 400, out);
          dispatchAsyncEvent('subprocessor.activated', {
            subprocessorId: out.subprocessor.id,
            certId: out.certificate ? out.certificate.certId : null
          });
          return sendJson(res, 200, out);
        }
      }

      // Notices & Markdown Bulletin
      if (method === 'GET' && pathname === '/api/v1/notices') {
        return sendJson(res, 200, { notices: store.state.subprocessorNotices });
      }

      const noticeMdMatch = /^\/api\/v1\/notices\/([^/]+)\/markdown$/.exec(pathname);
      if (method === 'GET' && noticeMdMatch) {
        const md = renderSubprocessorNoticeMarkdown(store, decodeURIComponent(noticeMdMatch[1]));
        if (!md) return sendJson(res, 404, { error: 'Notice not found', code: 'NOTICE_NOT_FOUND' });
        return sendText(res, 200, md, 'text/markdown; charset=utf-8');
      }

      // Subscribers
      if (method === 'GET' && pathname === '/api/v1/subscribers') {
        return sendJson(res, 200, { subscribers: store.state.subprocessorSubscribers });
      }

      if (method === 'POST' && pathname === '/api/v1/subscribers') {
        const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel', 'revops']);
        if (!g.ok) return sendJson(res, g.status, g);
        const body = await readJsonBody(req);
        const out = addSubscriber(store, body, actor);
        if (out.error) return sendJson(res, out.status || 400, out);
        return sendJson(res, 201, out);
      }

      // Objections
      if (method === 'GET' && pathname === '/api/v1/objections') {
        const items = store.state.objections.filter((o) => isCustomerAllowed(authKey, o.customerSlug));
        return sendJson(res, 200, { objections: items });
      }

      if (method === 'POST' && pathname === '/api/v1/objections') {
        const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel', 'revops']);
        if (!g.ok) return sendJson(res, g.status, g);
        const body = await readJsonBody(req);
        const out = fileCustomerObjection(store, body, actor);
        if (out.error) return sendJson(res, out.status || 400, out);
        dispatchAsyncEvent('subprocessor.objection_filed', {
          objectionId: out.objection.id,
          subprocessorId: out.objection.subprocessorId,
          customerSlug: out.objection.customerSlug
        });
        return sendJson(res, 201, out);
      }

      const objResolveMatch = /^\/api\/v1\/objections\/([^/]+)\/resolve$/.exec(pathname);
      if (method === 'POST' && objResolveMatch) {
        const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel']);
        if (!g.ok) return sendJson(res, g.status, g);
        const body = await readJsonBody(req);
        const out = resolveCustomerObjection(store, decodeURIComponent(objResolveMatch[1]), body, actor, authKey.role);
        if (out.error) return sendJson(res, out.status || 400, out);
        dispatchAsyncEvent('subprocessor.objection_resolved', {
          objectionId: out.objection.id,
          outcome: out.objection.resolutionOutcome,
          certId: out.certificate.certId
        });
        return sendJson(res, 200, out);
      }

      // Dual-Control SoD Redline Waivers
      if (method === 'GET' && pathname === '/api/v1/waivers') {
        const items = store.state.waivers.filter((w) => isCustomerAllowed(authKey, w.customerSlug));
        return sendJson(res, 200, { waivers: items });
      }

      if (method === 'POST' && pathname === '/api/v1/waivers') {
        const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel', 'revops']);
        if (!g.ok) return sendJson(res, g.status, g);
        const body = await readJsonBody(req);
        const out = requestRedlineWaiver(store, body, body.requestedBy || actor, authKey.role);
        if (out.error) return sendJson(res, out.status || 400, out);
        dispatchAsyncEvent('waiver.requested', { waiverId: out.waiver.id, agreementId: out.waiver.agreementId });
        return sendJson(res, 201, out);
      }

      const waiverDecideMatch = /^\/api\/v1\/waivers\/([^/]+)\/decide$/.exec(pathname);
      if (method === 'POST' && waiverDecideMatch) {
        const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel']);
        if (!g.ok) return sendJson(res, g.status, g);
        const body = await readJsonBody(req);
        const out = decideRedlineWaiver(
          store,
          decodeURIComponent(waiverDecideMatch[1]),
          body,
          body.approverEmail || actor,
          authKey.role
        );
        if (out.error) return sendJson(res, out.status || 400, out);
        dispatchAsyncEvent('waiver.decided', {
          waiverId: out.waiver.id,
          status: out.waiver.status,
          certId: out.certificate ? out.certificate.certId : null
        });
        return sendJson(res, 200, out);
      }

      // CRM / Deal-Close DPA Compliance Gate
      if (method === 'GET' && pathname === '/api/v1/gates/evaluations') {
        const items = store.state.gateEvaluations.filter((e) => isCustomerAllowed(authKey, e.customerSlug));
        return sendJson(res, 200, { evaluations: items });
      }

      if (method === 'POST' && pathname === '/api/v1/gates/evaluate') {
        const body = await readJsonBody(req);
        if (body.customerSlug && !isCustomerAllowed(authKey, body.customerSlug)) {
          return sendJson(res, 403, { error: 'API key scope forbids evaluating this customer', code: 'SCOPE_FORBIDDEN' });
        }
        const out = evaluateDealComplianceGate(store, body, actor);
        if (out.error) return sendJson(res, out.status || 400, out);
        if (!out.passed) {
          dispatchAsyncEvent('gate.blocked', {
            customerSlug: out.evaluation.customerSlug,
            blockers: out.evaluation.blockers.map((b) => b.code)
          });
        }
        if (body.enforce === true && !out.passed) {
          return sendJson(res, 409, {
            error: 'Deal/Tenant blocked by DPA Compliance Gate',
            code: 'DPA_GATE_BLOCKED',
            ...out
          });
        }
        return sendJson(res, 200, out);
      }

      // Compliance Radar Sweep & Posture Certification
      if (method === 'POST' && pathname === '/api/v1/radar/sweep') {
        const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel', 'security_lead']);
        if (!g.ok) return sendJson(res, g.status, g);
        const body = await readJsonBody(req);
        const out = runComplianceSweep(
          store,
          {
            nowMs: body.nowMs ? Number(body.nowMs) : Date.now(),
            cooldownMs: body.cooldownMs !== undefined ? Number(body.cooldownMs) : 60000
          },
          actor
        );
        dispatchAsyncEvent('sweep.completed', { score: out.readiness.score, triggeredEvents: out.events.length });
        return sendJson(res, 200, out);
      }

      if (method === 'POST' && pathname === '/api/v1/posture/certify') {
        const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel']);
        if (!g.ok) return sendJson(res, g.status, g);
        const out = issueWorkspacePostureCertificate(store, actor);
        dispatchAsyncEvent('posture.certified', { certId: out.certificate.certId, score: out.readiness.score });
        return sendJson(res, 201, out);
      }

      // Encrypted AES-256-GCM Legal & TIA Vault
      if (method === 'GET' && pathname === '/api/v1/vault') {
        const docs = store.state.vaultDocuments
          .filter((d) => !d.customerSlug || isCustomerAllowed(authKey, d.customerSlug))
          .map(({ ciphertextBase64, ivHex, authTagHex, ...meta }) => meta);
        return sendJson(res, 200, { activeKeyId: store.state.vaultKeys.activeKeyId, documents: docs });
      }

      if (method === 'POST' && pathname === '/api/v1/vault') {
        const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel', 'security_lead']);
        if (!g.ok) return sendJson(res, g.status, g);
        const body = await readJsonBody(req);
        const out = storeVaultDocument(store, body, actor);
        if (out.error) return sendJson(res, out.status || 400, out);
        dispatchAsyncEvent('vault.document_stored', { documentId: out.document.id, docType: out.document.docType });
        return sendJson(res, 201, out);
      }

      if (method === 'POST' && pathname === '/api/v1/vault/rotate-key') {
        const g = requireRoles(authKey, ['admin', 'dpo', 'security_lead']);
        if (!g.ok) return sendJson(res, g.status, g);
        const out = rotateVaultKey(store, actor);
        dispatchAsyncEvent('vault.key_rotated', { activeKeyId: out.activeKeyId, rewrappedCount: out.rewrappedCount });
        return sendJson(res, 200, out);
      }

      const vaultDecryptMatch = /^\/api\/v1\/vault\/([^/]+)\/decrypt$/.exec(pathname);
      if (method === 'POST' && vaultDecryptMatch) {
        const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel', 'security_lead']);
        if (!g.ok) return sendJson(res, g.status, g);
        const out = decryptVaultDocument(store, decodeURIComponent(vaultDecryptMatch[1]), actor);
        if (out.error) return sendJson(res, out.status || 400, out);
        return sendJson(res, 200, out);
      }

      // Customer Portals Management
      if (method === 'GET' && pathname === '/api/v1/portals') {
        const portals = store.state.portals
          .filter((p) => isCustomerAllowed(authKey, p.customerSlug))
          .map(({ pinHash, ...rest }) => rest);
        return sendJson(res, 200, { portals });
      }

      if (method === 'POST' && pathname === '/api/v1/portals') {
        const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel', 'revops']);
        if (!g.ok) return sendJson(res, g.status, g);
        const body = await readJsonBody(req);
        const agreement = store.state.agreements.find(
          (a) => a.id === body.agreementId || a.customerSlug === normalizeSlug(body.customerSlug || '')
        );
        if (!agreement) {
          return sendJson(res, 404, { error: 'Agreement not found for portal creation', code: 'DPA_NOT_FOUND' });
        }
        if (!isCustomerAllowed(authKey, agreement.customerSlug)) {
          return sendJson(res, 403, { error: 'API key scope forbids this customer', code: 'SCOPE_FORBIDDEN' });
        }
        const ttlSeconds = Math.min(86400 * 90, Math.max(300, Number(body.ttlDays || 30) * 86400));
        const signed = signToken(
          {
            agreementId: agreement.id,
            customerSlug: agreement.customerSlug,
            customerLegalName: agreement.customerLegalName,
            scope: 'customer_privacy_portal'
          },
          store.state.workspace.portalSigningSecret,
          ttlSeconds,
          'DPCP1'
        );
        const pinStr = body.pin ? String(body.pin).trim() : '';
        const portal = {
          id: `prt_${signed.payload.jti}`,
          jti: signed.payload.jti,
          agreementId: agreement.id,
          customerSlug: agreement.customerSlug,
          customerLegalName: agreement.customerLegalName,
          pinHash: pinStr ? hashPin(pinStr) : null,
          pinRequired: Boolean(pinStr),
          token: signed.token,
          expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
          revoked: false,
          createdBy: actor,
          createdAt: new Date().toISOString()
        };
        store.state.portals.push(portal);
        store.appendAudit({
          action: 'portal.issued',
          actor,
          resourceType: 'portal',
          resourceId: portal.id,
          details: { agreementId: agreement.id, customerSlug: agreement.customerSlug, pinRequired: portal.pinRequired }
        });
        store.save();
        const { pinHash, ...safePortal } = portal;
        return sendJson(res, 201, {
          portal: safePortal,
          portalPath: `/portal/${encodeURIComponent(portal.token)}`
        });
      }

      const portalRevokeMatch = /^\/api\/v1\/portals\/([^/]+)\/revoke$/.exec(pathname);
      if (method === 'POST' && portalRevokeMatch) {
        const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel']);
        if (!g.ok) return sendJson(res, g.status, g);
        const jti = decodeURIComponent(portalRevokeMatch[1]);
        const portal = store.state.portals.find((p) => p.jti === jti || p.id === jti);
        if (!portal) {
          return sendJson(res, 404, { error: 'Portal not found', code: 'PORTAL_NOT_FOUND' });
        }
        portal.revoked = true;
        portal.revokedAt = new Date().toISOString();
        store.revokeJti(portal.jti, actor, 'portal_revoked');
        return sendJson(res, 200, { revoked: true, jti: portal.jti, portalId: portal.id });
      }

      // Certificates & JWKS Rotation
      if (method === 'GET' && pathname === '/api/v1/certificates') {
        const typeFilter = urlObj.searchParams.get('type');
        let certs = store.state.certificates;
        if (typeFilter) certs = certs.filter((c) => c.certType === typeFilter);
        return sendJson(res, 200, { activeKid: store.state.signingKeys.activeKid, certificates: certs });
      }

      if (method === 'POST' && pathname === '/api/v1/jwks/rotate') {
        const g = requireRoles(authKey, ['admin', 'dpo']);
        if (!g.ok) return sendJson(res, g.status, g);
        const nextKey = store.rotateSigningKey(actor);
        dispatchAsyncEvent('jwks.rotated', { activeKid: nextKey.kid });
        return sendJson(res, 200, {
          activeKid: nextKey.kid,
          jwks: buildJwks(store.state.signingKeys.keys)
        });
      }

      // API Key Management
      if (method === 'GET' && pathname === '/api/v1/api-keys') {
        const g = requireRoles(authKey, ['admin', 'dpo']);
        if (!g.ok) return sendJson(res, g.status, g);
        const keys = store.state.apiKeys.map(({ hash, ...safe }) => safe);
        return sendJson(res, 200, { apiKeys: keys });
      }

      if (method === 'POST' && pathname === '/api/v1/api-keys') {
        const g = requireRoles(authKey, ['admin']);
        if (!g.ok) return sendJson(res, g.status, g);
        const body = await readJsonBody(req);
        const created = store.createApiKey({
          name: body.name,
          role: body.role || 'revops',
          allowedCustomerSlugs: body.allowedCustomerSlugs || null,
          createdBy: actor
        });
        const { hash, ...safeRecord } = created.record;
        return sendJson(res, 201, { apiKey: safeRecord, rawKey: created.rawKey });
      }

      const keyRevokeMatch = /^\/api\/v1\/api-keys\/([^/]+)\/revoke$/.exec(pathname);
      if (method === 'POST' && keyRevokeMatch) {
        const g = requireRoles(authKey, ['admin']);
        if (!g.ok) return sendJson(res, g.status, g);
        const rec = store.revokeApiKey(decodeURIComponent(keyRevokeMatch[1]), actor);
        if (!rec) return sendJson(res, 404, { error: 'API key not found', code: 'API_KEY_NOT_FOUND' });
        return sendJson(res, 200, { revoked: true, id: rec.id });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/v1/webhooks') {
        const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel', 'security_lead']);
        if (!g.ok) return sendJson(res, g.status, g);
        const hooks = store.state.webhooks.map(({ primarySecret, previousSecret, ...safe }) => ({
          ...safe,
          primarySecretPrefix: primarySecret ? primarySecret.slice(0, 12) + '...' : null,
          hasPreviousSecret: Boolean(previousSecret)
        }));
        return sendJson(res, 200, { webhooks: hooks });
      }

      if (method === 'GET' && pathname === '/api/v1/webhooks/deliveries') {
        const g = requireRoles(authKey, ['admin', 'dpo', 'legal_counsel', 'security_lead']);
        if (!g.ok) return sendJson(res, g.status, g);
        return sendJson(res, 200, { deliveries: store.state.webhookDeliveries.slice().reverse() });
      }

      if (method === 'POST' && pathname === '/api/v1/webhooks') {
        const g = requireRoles(authKey, ['admin', 'dpo', 'security_lead']);
        if (!g.ok) return sendJson(res, g.status, g);
        const body = await readJsonBody(req);
        const out = registerWebhook(store, body, actor, { allowLocalTestWebhooks });
        if (out.error) return sendJson(res, out.status || 400, out);
        return sendJson(res, 201, out);
      }

      const hookRotateMatch = /^\/api\/v1\/webhooks\/([^/]+)\/rotate-secret$/.exec(pathname);
      if (method === 'POST' && hookRotateMatch) {
        const g = requireRoles(authKey, ['admin', 'dpo', 'security_lead']);
        if (!g.ok) return sendJson(res, g.status, g);
        const body = await readJsonBody(req);
        const out = rotateWebhookSecret(store, decodeURIComponent(hookRotateMatch[1]), actor, body.overlapHours);
        if (out.error) return sendJson(res, out.status || 400, out);
        return sendJson(res, 200, out);
      }

      const hookTestMatch = /^\/api\/v1\/webhooks\/([^/]+)\/test$/.exec(pathname);
      if (method === 'POST' && hookTestMatch) {
        const g = requireRoles(authKey, ['admin', 'dpo', 'security_lead']);
        if (!g.ok) return sendJson(res, g.status, g);
        const hook = store.state.webhooks.find((w) => w.id === decodeURIComponent(hookTestMatch[1]));
        if (!hook) return sendJson(res, 404, { error: 'Webhook not found', code: 'WEBHOOK_NOT_FOUND' });
        const delivery = await deliverToHook(
          store,
          hook,
          'webhook.test',
          { message: 'DPAForge test ping', workspaceId: store.state.workspace.id },
          { allowLocalTestWebhooks }
        );
        return sendJson(res, 200, { delivery });
      }

      // Exports (Formula-Safe UTF-8 BOM CSV & Executive Compliance Pack A4 HTML)
      if (method === 'GET' && pathname === '/api/v1/exports/agreements.csv') {
        return sendText(res, 200, exportAgreementsCsv(store), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="dpaforge-agreements.csv"'
        });
      }
      if (method === 'GET' && pathname === '/api/v1/exports/subprocessors.csv') {
        return sendText(res, 200, exportSubprocessorsCsv(store), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="dpaforge-subprocessors.csv"'
        });
      }
      if (method === 'GET' && pathname === '/api/v1/exports/objections-waivers.csv') {
        return sendText(res, 200, exportObjectionsAndWaiversCsv(store), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="dpaforge-objections-waivers.csv"'
        });
      }
      if (method === 'GET' && pathname === '/api/v1/exports/audit.csv') {
        return sendText(res, 200, exportAuditCsv(store), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="dpaforge-audit-chain.csv"'
        });
      }
      if (method === 'GET' && pathname === '/api/v1/exports/compliance-pack.html') {
        const html = renderExecutiveCompliancePackA4Html(store);
        return sendText(res, 200, html, 'text/html; charset=utf-8', {}, PRINT_DOC_CSP);
      }

      // Audit Log & Chain Verification
      if (method === 'GET' && pathname === '/api/v1/audit') {
        const limit = Math.min(500, Math.max(1, Number(urlObj.searchParams.get('limit') || 100)));
        const items = store.state.auditLog.slice(-limit).reverse();
        return sendJson(res, 200, { total: store.state.auditLog.length, auditLog: items });
      }

      if (method === 'GET' && pathname === '/api/v1/audit/verify') {
        return sendJson(res, 200, store.verifyAuditChain());
      }

      return sendJson(res, 404, { error: `Unknown endpoint: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      if (err && err.status && err.code) {
        return sendJson(res, err.status, { error: err.error, code: err.code });
      }
      return sendJson(res, 500, {
        error: err && err.message ? err.message : 'Internal server error',
        code: 'INTERNAL_ERROR'
      });
    }
  });

  server.on('close', () => {
    sseHub.closeAll();
  });

  return { server, store, sseHub, seedInfo };
}

function startServer(options = {}) {
  const port = Number(options.port ?? process.env.PORT ?? 4050);
  const host = options.host || process.env.HOST || '127.0.0.1';
  const dataFile = options.dataFile !== undefined
    ? options.dataFile
    : process.env.DPAFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'dpaforge-state.json');

  const ctx = createServer({
    dataFile,
    seed: options.seed !== false,
    allowLocalTestWebhooks: Boolean(options.allowLocalTestWebhooks || process.env.DPAFORGE_ALLOW_LOCAL_WEBHOOKS === '1')
  });

  return new Promise((resolve) => {
    ctx.server.listen(port, host, () => {
      const addr = ctx.server.address();
      const actualPort = typeof addr === 'object' && addr ? addr.port : port;
      resolve({
        ...ctx,
        port: actualPort,
        baseUrl: `http://${host}:${actualPort}`
      });
    });
  });
}

if (require.main === module) {
  startServer().then(({ baseUrl, seedInfo }) => {
    console.log(`[DPAForge] Running on ${baseUrl}`);
    if (seedInfo && seedInfo.apiKeys) {
      console.log('[DPAForge] Initialized Demo Workspace API Keys (store securely):');
      for (const [role, key] of Object.entries(seedInfo.apiKeys)) {
        console.log(`  - ${role}: ${key}`);
      }
      if (seedInfo.demoPortal) {
        console.log(`[DPAForge] Demo Customer Counter-Sign Portal (${seedInfo.demoPortal.customerSlug}): ${baseUrl}/portal/${seedInfo.demoPortal.token} (PIN: ${seedInfo.demoPortal.pin})`);
      }
    }
  });
}

module.exports = { createServer, startServer };
