'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const {
  ROLE_PERMISSIONS,
  assertNoPrototypePollution,
  hasPermission,
  canAccessMemberState,
  securityHeaders,
  getJwks,
  rotateSigningKeys,
  verifyPortalToken,
  verifyAuditChain,
} = require('./security');
const {
  ESPR_PRODUCT_GROUPS,
  validateEori,
  validateGtin14,
  validateCasNumber,
  calculateRepairabilityIndex,
  evaluateCircularityAndSoc,
  evaluateUnsoldGoodsDisposal,
} = require('./espr-engine');
const {
  registerOperator,
  registerProduct,
  submitAssessment,
  verifyAssessment,
  draftPassport,
  updateDraftPassport,
  sealPassport,
  recordRepairEvent,
  projectPassportView,
  recordUnsoldGoodsEvent,
  approveUnsoldDerogation,
  draftUnsoldDisclosure,
  certifyUnsoldDisclosure,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  toggleGlobalFreeze,
  evaluateMarketGate,
  runPostureRadar,
  createPortalInvite,
  loginPortal,
  revokePortalInvite,
  getPortalWorkspace,
  submitPortalMessage,
  computeOverview,
} = require('./passport-engine');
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
const { exportPassportsCsv, exportUnsoldGoodsCsv, exportAuditPackHtml } = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 2 * 1024 * 1024;

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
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
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') {
          reject(err);
          return;
        }
        const parseErr = new Error('Invalid JSON body');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

function resolveActor(req) {
  const rawRole = String(req.headers['x-role'] || 'ADMIN').trim().toUpperCase();
  const role = ROLE_PERMISSIONS[rawRole] ? rawRole : 'AUDITOR';
  let memberStateScope = req.headers['x-member-state-scope']
    ? String(req.headers['x-member-state-scope']).trim().toUpperCase()
    : role === 'FR_BRAND_MGR'
      ? 'FR'
      : 'ALL';
  return {
    id: String(req.headers['x-actor-id'] || `usr_${role.toLowerCase()}`),
    email: String(req.headers['x-actor-email'] || `${role.toLowerCase()}@dppforge.eu`),
    role,
    memberStateScope,
  };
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

function sendText(res, status, body, contentType, extraHeaders = {}) {
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function serveStatic(res, filePath, contentType) {
  if (!fs.existsSync(filePath)) {
    sendJson(res, 404, { error: 'Static asset not found', code: 'NOT_FOUND' });
    return;
  }
  const content = fs.readFileSync(filePath);
  res.writeHead(200, {
    ...securityHeaders(),
    'Content-Type': contentType,
    'Cache-Control': 'no-cache',
  });
  res.end(content);
}

function requirePerm(actor, perm) {
  if (!hasPermission(actor, perm)) {
    const err = new Error(`Role ${actor.role} lacks required permission: ${perm}`);
    err.status = 403;
    err.code = 'FORBIDDEN_ROLE_PERMISSION';
    throw err;
  }
}

function enforceMemberState(actor, memberState) {
  if (!canAccessMemberState(actor, memberState)) {
    const err = new Error(`Actor scope (${actor.memberStateScope}) cannot access member state ${memberState}`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_FORBIDDEN';
    throw err;
  }
}

function extractPortalToken(req) {
  const auth = String(req.headers.authorization || '').trim();
  if (auth.toLowerCase().startsWith('bearer ')) return auth.slice(7).trim();
  if (req.headers['x-portal-token']) return String(req.headers['x-portal-token']).trim();
  return null;
}

function createServer(options = {}) {
  const dataFile = options.dataFile || process.env.DPPFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'dppforge-state.json');
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks || process.env.DPPFORGE_ALLOW_LOCALHOST_WEBHOOKS === 'true');
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  async function emitDomainEvent(eventName, payload) {
    sseHub.broadcast(eventName, payload);
    const state = store.getState();
    const deliveries = await dispatchEvent(state, eventName, payload, { allowLocalhost: allowLocalhostWebhooks });
    if (deliveries.length > 0) store.save();
    return deliveries;
  }

  function renderMetrics(state) {
    const sealed = (state.passports || []).filter((p) => p.status === 'SEALED').length;
    const drafts = (state.passports || []).filter((p) => p.status !== 'SEALED').length;
    const prohibited = (state.unsoldEvents || []).filter((e) => e.prohibitedDestruction).length;
    const certified = (state.disclosures || []).filter((d) => d.status === 'CERTIFIED_LOCKED').length;
    const freeze = state.governance?.globalFreeze?.active ? 1 : 0;
    return [
      '# HELP dppforge_passports_sealed_total Total sealed EU ESPR Digital Product Passports',
      '# TYPE dppforge_passports_sealed_total gauge',
      `dppforge_passports_sealed_total ${sealed}`,
      '# HELP dppforge_passports_draft_total Total draft Digital Product Passports',
      '# TYPE dppforge_passports_draft_total gauge',
      `dppforge_passports_draft_total ${drafts}`,
      '# HELP dppforge_unsold_prohibited_total Prohibited Annex VII unsold-goods destruction incidents',
      '# TYPE dppforge_unsold_prohibited_total gauge',
      `dppforge_unsold_prohibited_total ${prohibited}`,
      '# HELP dppforge_disclosures_certified_total Certified Art. 24 annual unsold-goods disclosures',
      '# TYPE dppforge_disclosures_certified_total gauge',
      `dppforge_disclosures_certified_total ${certified}`,
      '# HELP dppforge_global_freeze_active Whether global ESPR regulatory freeze is active',
      '# TYPE dppforge_global_freeze_active gauge',
      `dppforge_global_freeze_active ${freeze}`,
      '# HELP dppforge_audit_chain_entries_total Total tamper-evident SHA-256 audit log entries',
      '# TYPE dppforge_audit_chain_entries_total counter',
      `dppforge_audit_chain_entries_total ${(state.auditLog || []).length}`,
    ].join('\n') + '\n';
  }

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = urlObj.pathname;
      const method = req.method.toUpperCase();

      // Static routes
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStatic(res, path.join(PUBLIC_DIR, 'index.html'), 'text/html; charset=utf-8');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStatic(res, path.join(PUBLIC_DIR, 'portal.html'), 'text/html; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/app.js') {
        return serveStatic(res, path.join(PUBLIC_DIR, 'app.js'), 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/portal.js') {
        return serveStatic(res, path.join(PUBLIC_DIR, 'portal.js'), 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/widget.js') {
        return serveStatic(res, path.join(PUBLIC_DIR, 'widget.js'), 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/styles.css') {
        return serveStatic(res, path.join(PUBLIC_DIR, 'styles.css'), 'text/css; charset=utf-8');
      }

      // Public Infrastructure & Consumer ESPR DPP Endpoints
      if (method === 'GET' && pathname === '/health') {
        const st = store.getState();
        return sendJson(res, 200, {
          ok: true,
          service: 'DPPForge',
          regulation: 'EU ESPR (EU 2024/1781)',
          version: '1.0.0',
          passportsSealed: (st.passports || []).filter((p) => p.status === 'SEALED').length,
          globalFreezeActive: Boolean(st.governance?.globalFreeze?.active),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(store.getState()));
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, renderMetrics(store.getState()), 'text/plain; version=0.0.4; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/espr/groups') {
        return sendJson(res, 200, { groups: Object.values(ESPR_PRODUCT_GROUPS) });
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const year = Number(urlObj.searchParams.get('year')) || 2026;
        const st = store.getState();
        return sendJson(res, 200, {
          reportingYear: year,
          sealedPassports: (st.passports || []).filter((p) => p.status === 'SEALED').length,
          verifiedAssessments: (st.assessments || []).filter((a) => a.status === 'VERIFIED').length,
          prohibitedUnsoldEvents: (st.unsoldEvents || []).filter((e) => e.prohibitedDestruction).length,
          globalFreezeActive: Boolean(st.governance?.globalFreeze?.active),
        });
      }

      const pubDppMatch = pathname.match(/^\/api\/public\/passports\/([^/]+)$/);
      if (method === 'GET' && pubDppMatch) {
        const passportId = decodeURIComponent(pubDppMatch[1]);
        const jsonLd = projectPassportView(store.getState(), passportId, 'PUBLIC');
        return sendJson(res, 200, jsonLd, { 'Content-Type': 'application/ld+json; charset=utf-8' });
      }

      const pubQrMatch = pathname.match(/^\/api\/public\/passports\/([^/]+)\/qr\.svg$/);
      if (method === 'GET' && pubQrMatch) {
        const passportId = decodeURIComponent(pubQrMatch[1]);
        const dpp = (store.getState().passports || []).find((p) => p.id === passportId);
        if (!dpp) return sendJson(res, 404, { error: 'Passport not found', code: 'PASSPORT_NOT_FOUND' });
        return sendText(res, 200, dpp.qrSvg, 'image/svg+xml; charset=utf-8');
      }

      // External Portal Authentication & Scoped Partner Routes (never shadow admin /api/portal/invites)
      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const session = store.mutate((st) => loginPortal(st, body));
        return sendJson(res, 200, session);
      }

      if (
        pathname === '/api/portal/workspace' ||
        pathname === '/api/portal/messages' ||
        pathname === '/api/portal/repairs' ||
        pathname === '/api/portal/vault'
      ) {
        const token = extractPortalToken(req);
        const check = verifyPortalToken(store.getState(), token);
        if (!check.valid) {
          return sendJson(res, 401, { error: 'Unauthorized portal session', code: check.code });
        }
        const claims = check.payload;

        if (method === 'GET' && pathname === '/api/portal/workspace') {
          const workspace = getPortalWorkspace(store.getState(), claims);
          return sendJson(res, 200, workspace);
        }
        if (method === 'POST' && pathname === '/api/portal/messages') {
          const body = await readJsonBody(req);
          const msg = store.mutate((st) => submitPortalMessage(st, claims, body));
          await emitDomainEvent('portal.message_submitted', { messageId: msg.id, operatorId: claims.operatorId });
          return sendJson(res, 201, { message: msg });
        }
        if (method === 'POST' && pathname === '/api/portal/repairs') {
          if (claims.stakeholderType !== 'REPAIRER') {
            return sendJson(res, 403, { error: 'Only REPAIRER portal tokens may log repair events', code: 'PORTAL_ROLE_FORBIDDEN' });
          }
          const body = await readJsonBody(req);
          const dpp = (store.getState().passports || []).find((p) => p.id === body.passportId);
          if (!dpp) return sendJson(res, 404, { error: 'Passport not found', code: 'PASSPORT_NOT_FOUND' });
          if (dpp.operatorId !== claims.operatorId) {
            return sendJson(res, 403, { error: 'Cross-operator passport repair forbidden', code: 'PORTAL_OPERATOR_ISOLATION_FORBIDDEN' });
          }
          const portalActor = { id: claims.inviteId, email: claims.email, role: 'PORTAL_REPAIRER' };
          const repair = store.mutate((st) => recordRepairEvent(st, portalActor, dpp.id, body));
          await emitDomainEvent('passport.repair_recorded', { passportId: dpp.id, repairId: repair.id });
          return sendJson(res, 201, { repair });
        }
        if (method === 'POST' && pathname === '/api/portal/vault') {
          if (claims.stakeholderType !== 'SUPPLIER') {
            return sendJson(res, 403, { error: 'Only SUPPLIER portal tokens may submit supplier vault files', code: 'PORTAL_ROLE_FORBIDDEN' });
          }
          const body = await readJsonBody(req);
          if (body.operatorId && body.operatorId !== claims.operatorId) {
            return sendJson(res, 403, { error: 'Cross-operator vault upload forbidden', code: 'PORTAL_OPERATOR_ISOLATION_FORBIDDEN' });
          }
          const portalActor = { id: claims.inviteId, email: claims.email, role: 'PORTAL_SUPPLIER' };
          const doc = store.mutate((st) =>
            storeVaultDocument(st, portalActor, {
              ...body,
              operatorId: claims.operatorId,
              memberState: claims.memberState,
              docType: body.docType || 'SUPPLIER_BOM_DECLARATION',
            })
          );
          return sendJson(res, 201, { document: doc });
        }
      }

      // Internal RBAC-authenticated API
      const actor = resolveActor(req);

      if (method === 'GET' && pathname === '/api/events') {
        requirePerm(actor, 'overview:read');
        sseHub.subscribe(req, res);
        return;
      }

      if (method === 'GET' && pathname === '/api/overview') {
        requirePerm(actor, 'overview:read');
        const year = Number(urlObj.searchParams.get('year')) || 2026;
        return sendJson(res, 200, { overview: computeOverview(store.getState(), actor, year) });
      }

      // Stateless Calculators & Validators
      if (method === 'POST' && pathname === '/api/validate-eori') {
        requirePerm(actor, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateEori(body.eori));
      }
      if (method === 'POST' && pathname === '/api/validate-gtin') {
        requirePerm(actor, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateGtin14(body.gtin14));
      }
      if (method === 'POST' && pathname === '/api/validate-cas') {
        requirePerm(actor, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateCasNumber(body.casNumber));
      }
      if (method === 'POST' && pathname === '/api/calculate-repairability') {
        requirePerm(actor, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, { calculation: calculateRepairabilityIndex(body) });
      }
      if (method === 'POST' && pathname === '/api/calculate-circularity') {
        requirePerm(actor, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, { calculation: evaluateCircularityAndSoc(body) });
      }
      if (method === 'POST' && pathname === '/api/unsold/evaluate') {
        requirePerm(actor, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, { evaluation: evaluateUnsoldGoodsDisposal(body) });
      }

      // Operators
      if (method === 'GET' && pathname === '/api/operators') {
        requirePerm(actor, 'operators:read');
        const operators = (store.getState().operators || []).filter((o) => canAccessMemberState(actor, o.memberState));
        return sendJson(res, 200, { operators });
      }
      if (method === 'POST' && pathname === '/api/operators') {
        requirePerm(actor, 'operators:write');
        const body = await readJsonBody(req);
        const operator = store.mutate((st) => registerOperator(st, actor, body));
        await emitDomainEvent('operator.registered', { operatorId: operator.id, eori: operator.eori });
        return sendJson(res, 201, { operator });
      }

      // Products
      if (method === 'GET' && pathname === '/api/products') {
        requirePerm(actor, 'products:read');
        const products = (store.getState().products || []).filter((p) => canAccessMemberState(actor, p.memberState));
        return sendJson(res, 200, { products });
      }
      if (method === 'POST' && pathname === '/api/products') {
        requirePerm(actor, 'products:write');
        const body = await readJsonBody(req);
        const product = store.mutate((st) => registerProduct(st, actor, body));
        await emitDomainEvent('product.registered', { productId: product.id, gtin14: product.gtin14 });
        return sendJson(res, 201, { product });
      }

      // Assessments
      if (method === 'GET' && pathname === '/api/assessments') {
        requirePerm(actor, 'assessments:read');
        const assessments = (store.getState().assessments || []).filter((a) => canAccessMemberState(actor, a.memberState));
        return sendJson(res, 200, { assessments });
      }
      if (method === 'POST' && pathname === '/api/assessments') {
        requirePerm(actor, 'assessments:write');
        const body = await readJsonBody(req);
        const assessment = store.mutate((st) => submitAssessment(st, actor, body));
        await emitDomainEvent('assessment.submitted', { assessmentId: assessment.id, productId: assessment.productId });
        return sendJson(res, 201, { assessment });
      }
      const verifyAsmMatch = pathname.match(/^\/api\/assessments\/([^/]+)\/verify$/);
      if (method === 'POST' && verifyAsmMatch) {
        requirePerm(actor, 'assessments:verify');
        const body = await readJsonBody(req);
        const assessment = store.mutate((st) => verifyAssessment(st, actor, decodeURIComponent(verifyAsmMatch[1]), body));
        await emitDomainEvent('assessment.verified', { assessmentId: assessment.id, grade: assessment.repairability.grade });
        return sendJson(res, 200, { assessment });
      }

      // Passports
      if (method === 'GET' && pathname === '/api/passports') {
        requirePerm(actor, 'passports:read');
        const passports = (store.getState().passports || []).filter((p) => canAccessMemberState(actor, p.memberState));
        return sendJson(res, 200, { passports });
      }
      if (method === 'POST' && pathname === '/api/passports') {
        requirePerm(actor, 'passports:write');
        const body = await readJsonBody(req);
        const passport = store.mutate((st) => draftPassport(st, actor, body));
        await emitDomainEvent('passport.drafted', { passportId: passport.id, euRegistryUri: passport.euRegistryUri });
        return sendJson(res, 201, { passport });
      }

      const dppSealMatch = pathname.match(/^\/api\/passports\/([^/]+)\/seal$/);
      if (method === 'POST' && dppSealMatch) {
        requirePerm(actor, 'passports:seal');
        const passport = store.mutate((st) => sealPassport(st, actor, decodeURIComponent(dppSealMatch[1])));
        await emitDomainEvent('passport.sealed', { passportId: passport.id, euRegistryUri: passport.euRegistryUri });
        return sendJson(res, 200, { passport });
      }

      const dppRepairMatch = pathname.match(/^\/api\/passports\/([^/]+)\/repairs$/);
      if (method === 'POST' && dppRepairMatch) {
        requirePerm(actor, 'passports:repair');
        const body = await readJsonBody(req);
        const repair = store.mutate((st) => recordRepairEvent(st, actor, decodeURIComponent(dppRepairMatch[1]), body));
        await emitDomainEvent('passport.repair_recorded', { passportId: repair.passportId, repairId: repair.id });
        return sendJson(res, 201, { repair });
      }

      const dppJsonLdMatch = pathname.match(/^\/api\/passports\/([^/]+)\/jsonld$/);
      if (method === 'GET' && dppJsonLdMatch) {
        requirePerm(actor, 'passports:read');
        const id = decodeURIComponent(dppJsonLdMatch[1]);
        const dpp = (store.getState().passports || []).find((p) => p.id === id);
        if (!dpp) return sendJson(res, 404, { error: 'Passport not found', code: 'PASSPORT_NOT_FOUND' });
        enforceMemberState(actor, dpp.memberState);
        const tier = urlObj.searchParams.get('tier') || 'AUTHORITY_CUSTOMS';
        const jsonLd = projectPassportView(store.getState(), id, tier);
        return sendJson(res, 200, jsonLd, { 'Content-Type': 'application/ld+json; charset=utf-8' });
      }

      const dppIdMatch = pathname.match(/^\/api\/passports\/([^/]+)$/);
      if (dppIdMatch) {
        const id = decodeURIComponent(dppIdMatch[1]);
        if (method === 'GET') {
          requirePerm(actor, 'passports:read');
          const dpp = (store.getState().passports || []).find((p) => p.id === id);
          if (!dpp) return sendJson(res, 404, { error: 'Passport not found', code: 'PASSPORT_NOT_FOUND' });
          enforceMemberState(actor, dpp.memberState);
          return sendJson(res, 200, { passport: dpp });
        }
        if (method === 'PATCH') {
          requirePerm(actor, 'passports:write');
          const body = await readJsonBody(req);
          const passport = store.mutate((st) => updateDraftPassport(st, actor, id, body));
          return sendJson(res, 200, { passport });
        }
      }

      // Chapter VI Unsold-Goods Destruction Ban Ledger
      if (method === 'GET' && pathname === '/api/unsold') {
        requirePerm(actor, 'unsold:read');
        const yearParam = urlObj.searchParams.get('year');
        const events = (store.getState().unsoldEvents || []).filter(
          (e) =>
            canAccessMemberState(actor, e.memberState) &&
            (!yearParam || Number(e.reportingYear) === Number(yearParam))
        );
        return sendJson(res, 200, { events });
      }
      if (method === 'POST' && pathname === '/api/unsold') {
        requirePerm(actor, 'unsold:write');
        const body = await readJsonBody(req);
        const event = store.mutate((st) => recordUnsoldGoodsEvent(st, actor, body));
        await emitDomainEvent('unsold.event_recorded', { eventId: event.id, complianceStatus: event.complianceStatus });
        return sendJson(res, 201, { event });
      }
      const approveUnsoldMatch = pathname.match(/^\/api\/unsold\/([^/]+)\/approve$/);
      if (method === 'POST' && approveUnsoldMatch) {
        requirePerm(actor, 'unsold:approve');
        const event = store.mutate((st) => approveUnsoldDerogation(st, actor, decodeURIComponent(approveUnsoldMatch[1])));
        await emitDomainEvent('unsold.derogation_approved', { eventId: event.id });
        return sendJson(res, 200, { event });
      }

      // Art. 24 Annual Unsold-Goods Disclosures
      if (method === 'GET' && pathname === '/api/disclosures') {
        requirePerm(actor, 'disclosures:read');
        const disclosures = (store.getState().disclosures || []).filter((d) => canAccessMemberState(actor, d.memberState));
        return sendJson(res, 200, { disclosures });
      }
      if (method === 'POST' && pathname === '/api/disclosures') {
        requirePerm(actor, 'disclosures:write');
        const body = await readJsonBody(req);
        const disclosure = store.mutate((st) => draftUnsoldDisclosure(st, actor, body));
        return sendJson(res, 201, { disclosure });
      }
      const certDiscMatch = pathname.match(/^\/api\/disclosures\/([^/]+)\/certify$/);
      if (method === 'POST' && certDiscMatch) {
        requirePerm(actor, 'disclosures:certify');
        const disclosure = store.mutate((st) => certifyUnsoldDisclosure(st, actor, decodeURIComponent(certDiscMatch[1])));
        await emitDomainEvent('disclosure.certified', { disclosureId: disclosure.id, reportingYear: disclosure.reportingYear });
        return sendJson(res, 200, { disclosure });
      }

      // EU Market Placement & Customs Gate
      if (method === 'GET' && pathname === '/api/market-gate') {
        requirePerm(actor, 'overview:read');
        const gate = evaluateMarketGate(store.getState(), {
          passportId: urlObj.searchParams.get('passportId'),
          euRegistryUri: urlObj.searchParams.get('euRegistryUri'),
          gtin14: urlObj.searchParams.get('gtin14'),
          productId: urlObj.searchParams.get('productId'),
          operatorId: urlObj.searchParams.get('operatorId'),
          eori: urlObj.searchParams.get('eori'),
          year: urlObj.searchParams.get('year'),
        });
        return sendJson(res, 200, { gate });
      }

      // Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        requirePerm(actor, 'waivers:read');
        const waivers = (store.getState().waivers || []).filter((w) => canAccessMemberState(actor, w.memberState));
        return sendJson(res, 200, { waivers });
      }
      if (method === 'POST' && pathname === '/api/waivers') {
        requirePerm(actor, 'waivers:write');
        const body = await readJsonBody(req);
        const waiver = store.mutate((st) => requestWaiver(st, actor, body));
        return sendJson(res, 201, { waiver });
      }
      const approveWaivMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && approveWaivMatch) {
        requirePerm(actor, 'waivers:approve');
        const waiver = store.mutate((st) => approveWaiver(st, actor, decodeURIComponent(approveWaivMatch[1])));
        await emitDomainEvent('waiver.approved', { waiverId: waiver.id, violationCode: waiver.violationCode });
        return sendJson(res, 200, { waiver });
      }
      const revokeWaivMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokeWaivMatch) {
        requirePerm(actor, 'waivers:approve');
        const waiver = store.mutate((st) => revokeWaiver(st, actor, decodeURIComponent(revokeWaivMatch[1])));
        return sendJson(res, 200, { waiver });
      }

      // Governance Freeze & Posture Radar
      if (method === 'GET' && pathname === '/api/governance') {
        requirePerm(actor, 'overview:read');
        return sendJson(res, 200, { governance: store.getState().governance });
      }
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        requirePerm(actor, 'governance:freeze');
        const body = await readJsonBody(req);
        const globalFreeze = store.mutate((st) => toggleGlobalFreeze(st, actor, body));
        await emitDomainEvent('governance.freeze_toggled', globalFreeze);
        return sendJson(res, 200, { globalFreeze });
      }
      if (method === 'GET' && pathname === '/api/radar') {
        requirePerm(actor, 'overview:read');
        return sendJson(res, 200, { history: store.getState().radarHistory || [] });
      }
      if (method === 'POST' && pathname === '/api/radar/run') {
        requirePerm(actor, 'radar:run');
        const body = await readJsonBody(req);
        const sweep = store.mutate((st) => runPostureRadar(st, actor, body));
        await emitDomainEvent('radar.sweep_completed', { sweepId: sweep.id, postureScore: sweep.postureScore });
        return sendJson(res, 200, { sweep });
      }

      // 7-Year AES-256-GCM Vault
      if (method === 'GET' && pathname === '/api/vault') {
        requirePerm(actor, 'vault:read');
        const docs = (store.getState().vault?.documents || [])
          .filter((d) => canAccessMemberState(actor, d.memberState))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, {
          activeKekId: store.getState().vault?.activeKekId,
          documents: docs,
        });
      }
      if (method === 'POST' && pathname === '/api/vault') {
        requirePerm(actor, 'vault:write');
        const body = await readJsonBody(req);
        let ms = body.memberState;
        if (!ms && body.operatorId) {
          const op = (store.getState().operators || []).find((o) => o.id === body.operatorId);
          if (op) ms = op.memberState;
        }
        if (ms) enforceMemberState(actor, ms);
        const doc = store.mutate((st) => storeVaultDocument(st, actor, body));
        return sendJson(res, 201, { document: doc });
      }
      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        requirePerm(actor, 'vault:rotate');
        const result = store.mutate((st) => rotateVaultKek(st, actor));
        return sendJson(res, 200, result);
      }
      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'GET' && vaultDecryptMatch) {
        requirePerm(actor, 'vault:decrypt');
        const docId = decodeURIComponent(vaultDecryptMatch[1]);
        const target = (store.getState().vault?.documents || []).find((d) => d.id === docId);
        if (target) enforceMemberState(actor, target.memberState);
        const result = store.mutate((st) => decryptVaultDocument(st, actor, docId));
        return sendJson(res, 200, result);
      }
      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        requirePerm(actor, 'vault:hold');
        const docId = decodeURIComponent(vaultHoldMatch[1]);
        const target = (store.getState().vault?.documents || []).find((d) => d.id === docId);
        if (target) enforceMemberState(actor, target.memberState);
        const body = await readJsonBody(req);
        const doc = store.mutate((st) => setLegalHold(st, actor, docId, body.enabled, body.reason));
        return sendJson(res, 200, { document: doc });
      }
      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        requirePerm(actor, 'vault:shred');
        const docId = decodeURIComponent(vaultShredMatch[1]);
        const target = (store.getState().vault?.documents || []).find((d) => d.id === docId);
        if (target) enforceMemberState(actor, target.memberState);
        const doc = store.mutate((st) => shredVaultDocument(st, actor, docId));
        return sendJson(res, 200, { document: doc });
      }

      // Admin Portal Invites
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requirePerm(actor, 'portal:admin');
        const invites = (store.getState().portalInvites || [])
          .filter((i) => canAccessMemberState(actor, i.memberState))
          .map(({ pinHash, ...rest }) => rest);
        return sendJson(res, 200, { invites });
      }
      if (method === 'POST' && pathname === '/api/portal/invites') {
        requirePerm(actor, 'portal:admin');
        const body = await readJsonBody(req);
        const invite = store.mutate((st) => createPortalInvite(st, actor, body));
        return sendJson(res, 201, { invite });
      }
      const revokeInvMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokeInvMatch) {
        requirePerm(actor, 'portal:admin');
        const invite = store.mutate((st) => revokePortalInvite(st, actor, decodeURIComponent(revokeInvMatch[1])));
        return sendJson(res, 200, { invite });
      }

      // Webhooks & Replay
      if (method === 'GET' && pathname === '/api/webhooks') {
        requirePerm(actor, 'webhooks:read');
        return sendJson(res, 200, { webhooks: store.getState().webhooks || [] });
      }
      if (method === 'POST' && pathname === '/api/webhooks') {
        requirePerm(actor, 'webhooks:write');
        const body = await readJsonBody(req);
        const webhook = store.mutate((st) =>
          createWebhookEndpoint(st, actor, body, { allowLocalhost: allowLocalhostWebhooks })
        );
        return sendJson(res, 201, { webhook });
      }
      const rotWhMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && rotWhMatch) {
        requirePerm(actor, 'webhooks:write');
        const webhook = store.mutate((st) => rotateWebhookSecret(st, actor, decodeURIComponent(rotWhMatch[1])));
        return sendJson(res, 200, { webhook });
      }
      if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
        requirePerm(actor, 'webhooks:read');
        return sendJson(res, 200, { deliveries: store.getState().webhookDeliveries || [] });
      }
      const replayWhMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && replayWhMatch) {
        requirePerm(actor, 'webhooks:write');
        const delivery = await replayDelivery(store.getState(), actor, decodeURIComponent(replayWhMatch[1]), {
          allowLocalhost: allowLocalhostWebhooks,
        });
        store.save();
        return sendJson(res, 200, { delivery });
      }

      // Dual-Key Ed25519 JWKS Rotation
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        requirePerm(actor, 'keys:rotate');
        const jwks = store.mutate((st) => rotateSigningKeys(st, actor));
        return sendJson(res, 200, { jwks });
      }

      // Exports (Raw UTF-8 BOM CSV + XSS-safe A4 HTML Dossier)
      if (method === 'GET' && pathname === '/api/exports/passports.csv') {
        requirePerm(actor, 'exports:read');
        const csv = exportPassportsCsv(store.getState(), actor);
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="dppforge-passports.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/unsold.csv') {
        requirePerm(actor, 'exports:read');
        const year = Number(urlObj.searchParams.get('year')) || 2026;
        const csv = exportUnsoldGoodsCsv(store.getState(), actor, year);
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': `attachment; filename="dppforge-unsold-${year}.csv"`,
        });
      }
      if (method === 'GET' && pathname === '/api/exports/audit-pack.html') {
        requirePerm(actor, 'exports:read');
        const year = Number(urlObj.searchParams.get('year')) || 2026;
        const html = exportAuditPackHtml(store.getState(), actor, year);
        return sendText(res, 200, html, 'text/html; charset=utf-8');
      }

      // Tamper-Evident SHA-256 Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        requirePerm(actor, 'audit:read');
        const log = store.getState().auditLog || [];
        return sendJson(res, 200, {
          verification: verifyAuditChain(log),
          entries: log.slice(-100).reverse(),
        });
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'ROUTE_NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      const code = err.code || 'INTERNAL_SERVER_ERROR';
      sendJson(res, status, {
        error: err.message || 'Internal Server Error',
        code,
        ...(err.details ? { details: err.details } : {}),
      });
    }
  });

  server.dppStore = store;
  server.sseHub = sseHub;
  server.closeGracefully = () =>
    new Promise((resolve) => {
      sseHub.closeAll();
      server.close(() => resolve());
    });

  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3093);
  const host = process.env.HOST || '127.0.0.1';
  const srv = createServer();
  srv.listen(port, host, () => {
    console.log(`DPPForge EU ESPR (2024/1781) Studio running on http://${host}:${port}`);
  });
}

module.exports = { createServer };
