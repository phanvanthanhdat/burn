'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createSeedState } = require('./seed');
const {
  assertNoPrototypePollution,
  hasPermission,
  canAccessMemberState,
  securityHeaders,
  getJwks,
  rotateSigningKeys,
  verifyCertificateWithJwks,
  verifyPin,
  hashPin,
  issuePortalToken,
  verifyPortalToken,
  appendAudit,
  verifyAuditChain,
  randomId,
} = require('./security');
const {
  CN_CATALOG,
  FREE_ALLOCATION_FACTOR_BPS,
  validateEori,
  calculateEmbeddedEmissions,
  evaluateDeMinimis,
  evaluateCertificateAccount,
} = require('./cbam-engine');
const {
  registerImporter,
  registerInstallation,
  submitEmissionsDisclosure,
  verifyEmissionsDisclosure,
  recordImportConsignment,
  purchaseCertificates,
  repurchaseCertificates,
  submitSurrender,
  certifySurrender,
  draftDeclaration,
  certifyDeclaration,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  toggleFreeze,
  evaluateCustomsGate,
  runPostureRadar,
  computePortfolioOverview,
} = require('./declaration-engine');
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
  exportImportsCsv,
  exportCertificatesCsv,
  exportInstallationsCsv,
  exportDeclarationXml,
  exportDossierHtml,
  exportPrometheusMetrics,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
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

function sendRaw(res, status, contentType, body, extraHeaders = {}) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8');
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...extraHeaders,
  });
  res.end(buf);
}

async function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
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
        const e = new Error('Invalid JSON request body');
        e.status = 400;
        e.code = 'INVALID_JSON';
        reject(e);
      }
    });
    req.on('error', reject);
  });
}

function parseActor(req) {
  const role = String(req.headers['x-role'] || 'ADMIN').toUpperCase();
  const id = String(req.headers['x-actor-id'] || `usr_${role.toLowerCase()}`).trim();
  const email = String(req.headers['x-actor-email'] || `${role.toLowerCase()}@cbamforge.eu`).trim();
  const scopeHeader = req.headers['x-member-state-scope'];
  let memberStateScope = scopeHeader ? String(scopeHeader).toUpperCase() : 'ALL';
  if (role === 'DE_IMPORTER_MGR' && !scopeHeader) {
    memberStateScope = 'DE';
  }
  return { id, email, role, memberStateScope };
}

function requirePerm(actor, perm) {
  if (!hasPermission(actor, perm)) {
    const err = new Error(`Forbidden: role ${actor.role} lacks permission ${perm}`);
    err.status = 403;
    err.code = 'FORBIDDEN';
    throw err;
  }
}

function enforceMemberState(actor, memberState) {
  if (!canAccessMemberState(actor, memberState)) {
    const err = new Error(`Forbidden: actor scope (${actor.memberStateScope}) cannot access member state ${memberState}`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_FORBIDDEN';
    throw err;
  }
}

function serializeCnCatalog() {
  return Object.values(CN_CATALOG).map((c) => ({
    cnCode: c.cnCode,
    sector: c.sector,
    name: c.name,
    unit: c.unit,
    complexGood: c.complexGood,
    indirectIncludedInCertificates: c.indirectIncludedInCertificates,
    benchmarkGco2ePerUnit: c.benchmarkGco2ePerUnit.toString(),
    defaultDirectGco2ePerUnit: c.defaultDirectGco2ePerUnit.toString(),
    defaultIndirectGco2ePerUnit: c.defaultIndirectGco2ePerUnit.toString(),
    excludedFromDeMinimis: c.excludedFromDeMinimis,
  }));
}

function createApp(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'cbamforge.json');
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);
  const store = new AtomicStore(dataFile, createSeedState);
  const sseHub = new SseHub();

  function emitLive(eventName, payload) {
    sseHub.broadcast(eventName, payload);
    dispatchEvent(store.getState(), eventName, payload, { allowLocalhost: allowLocalhostWebhooks })
      .then(() => store.save())
      .catch(() => {});
  }

  function authenticatePortalRequest(req) {
    const auth = String(req.headers.authorization || '');
    const token = auth.startsWith('Bearer ')
      ? auth.slice(7).trim()
      : String(req.headers['x-portal-token'] || '').trim();
    const check = verifyPortalToken(store.getState(), token);
    if (!check.valid) {
      const err = new Error(`Portal authentication failed: ${check.code}`);
      err.status = 401;
      err.code = check.code;
      throw err;
    }
    return check.payload;
  }

  const server = http.createServer(async (req, res) => {
    const parsedUrl = new URL(req.url || '/', 'http://127.0.0.1');
    const pathname = parsedUrl.pathname;
    const method = req.method || 'GET';

    try {
      // --- PUBLIC & WELL-KNOWN ENDPOINTS ---
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          ok: true,
          product: 'CBAMForge',
          regulation: 'EU 2023/956',
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(store.getState()));
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendRaw(res, 200, 'text/plain; version=0.0.4; charset=utf-8', exportPrometheusMetrics(store.getState()));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const year = Number(parsedUrl.searchParams.get('year') || 2026);
        const ov = computePortfolioOverview(store.getState(), null, year);
        return sendJson(res, 200, {
          product: 'CBAMForge',
          regulation: 'EU 2023/956 Definitive Regime',
          reportingYear: ov.reportingYear,
          importerCount: ov.importerCount,
          installationCount: ov.installationCount,
          verifiedImportCount: ov.verifiedImportCount,
          defaultImportCount: ov.defaultImportCount,
          declarationsCertified: ov.declarationsCertified,
          globalFreezeActive: ov.globalFreezeActive,
          // Zero PII, zero EORI, zero commercial pricing exposed on public widget endpoint
        });
      }

      if (method === 'POST' && pathname === '/api/public/verify-certificate') {
        const body = await readJsonBody(req);
        const result = verifyCertificateWithJwks(body.token, getJwks(store.getState()), body.expectedPrefix || null);
        return sendJson(res, 200, result);
      }

      // --- STATIC UI & PORTAL ASSETS ---
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        const content = fs.readFileSync(path.join(PUBLIC_DIR, 'index.html'));
        return sendRaw(res, 200, MIME_TYPES['.html'], content);
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        const content = fs.readFileSync(path.join(PUBLIC_DIR, 'portal.html'));
        return sendRaw(res, 200, MIME_TYPES['.html'], content);
      }
      if (method === 'GET' && /^\/(app\.js|portal\.js|widget\.js|styles\.css)$/.test(pathname)) {
        const filePath = path.join(PUBLIC_DIR, pathname.slice(1));
        const ext = path.extname(filePath);
        const content = fs.readFileSync(filePath);
        return sendRaw(res, 200, MIME_TYPES[ext] || 'application/octet-stream', content);
      }

      // --- LIVE SSE STREAM ---
      if (method === 'GET' && pathname === '/api/events') {
        const actor = parseActor(req);
        requirePerm(actor, 'overview:read');
        return sseHub.subscribe(req, res);
      }

      // --- ZERO-LEAKAGE EXTERNAL PRODUCER & VERIFIER PORTAL ROUTES ---
      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const state = store.getState();
        const invite = (state.portalInvites || []).find((i) => i.id === body.inviteId && i.active);
        if (!invite || !verifyPin(body.pin || '', invite.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid portal invite ID or PIN', code: 'PORTAL_AUTH_FAILED' });
        }
        const issued = issuePortalToken(state, {
          inviteId: invite.id,
          role: invite.role,
          organizationName: invite.organizationName,
          contactEmail: invite.contactEmail,
          installationIds: invite.installationIds,
        });
        appendAudit(state, {
          action: 'portal.login_succeeded',
          actor: { id: invite.id, email: invite.contactEmail, role: invite.role },
          targetId: invite.id,
          details: { role: invite.role, installationCount: invite.installationIds.length },
        });
        store.save();
        return sendJson(res, 200, {
          token: issued.token,
          jti: issued.jti,
          expiresAt: issued.expiresAt,
          role: invite.role,
          organizationName: invite.organizationName,
          installationIds: invite.installationIds,
        });
      }

      if (method === 'GET' && pathname === '/api/portal/workspace') {
        const session = authenticatePortalRequest(req);
        const state = store.getState();
        const allowed = new Set(session.installationIds || []);
        const installations = (state.installations || []).filter((inst) => allowed.has(inst.id));
        const disclosures = (state.emissionsDisclosures || []).filter((d) => allowed.has(d.installationId));
        const vaultDocs = (state.vault?.documents || [])
          .filter((doc) => allowed.has(doc.installationId) && !doc.shredded)
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, {
          session: {
            inviteId: session.inviteId,
            role: session.role,
            organizationName: session.organizationName,
            installationIds: session.installationIds,
          },
          installations,
          disclosures,
          vaultDocuments: vaultDocs,
          // Zero EU importer pricing, zero EU EORIs, zero unrelated installations!
        });
      }

      if (method === 'POST' && pathname === '/api/portal/disclosures') {
        const session = authenticatePortalRequest(req);
        const body = await readJsonBody(req);
        if (!session.installationIds.includes(body.installationId)) {
          return sendJson(res, 403, {
            error: 'Cross-installation access is strictly forbidden',
            code: 'CROSS_INSTALLATION_FORBIDDEN',
          });
        }
        const portalActor = { id: session.inviteId, email: session.contactEmail, role: session.role };
        const disclosure = store.mutate((s) => submitEmissionsDisclosure(s, portalActor, body));
        emitLive('emissions.submitted', { disclosureId: disclosure.id, installationId: disclosure.installationId });
        return sendJson(res, 201, { disclosure });
      }

      if (method === 'POST' && /^\/api\/portal\/disclosures\/([^/]+)\/verify$/.test(pathname)) {
        const session = authenticatePortalRequest(req);
        if (session.role !== 'ACCREDITED_VERIFIER') {
          return sendJson(res, 403, {
            error: 'Only ACCREDITED_VERIFIER portal sessions may verify emissions disclosures',
            code: 'VERIFIER_ROLE_REQUIRED',
          });
        }
        const disclosureId = decodeURIComponent(pathname.split('/')[4]);
        const state = store.getState();
        const disc = (state.emissionsDisclosures || []).find((d) => d.id === disclosureId);
        if (!disc) {
          return sendJson(res, 404, { error: 'Disclosure not found', code: 'DISCLOSURE_NOT_FOUND' });
        }
        if (!session.installationIds.includes(disc.installationId)) {
          return sendJson(res, 403, {
            error: 'Verifier is not scoped to this installation',
            code: 'CROSS_INSTALLATION_FORBIDDEN',
          });
        }
        const body = await readJsonBody(req);
        const portalActor = { id: session.inviteId, email: session.contactEmail, role: session.role };
        const verified = store.mutate((s) => verifyEmissionsDisclosure(s, portalActor, disclosureId, body));
        emitLive('emissions.verified', { disclosureId: verified.id, installationId: verified.installationId });
        return sendJson(res, 200, { disclosure: verified });
      }

      if (method === 'POST' && pathname === '/api/portal/vault') {
        const session = authenticatePortalRequest(req);
        const body = await readJsonBody(req);
        if (!session.installationIds.includes(body.installationId)) {
          return sendJson(res, 403, {
            error: 'Cross-installation vault upload is forbidden',
            code: 'CROSS_INSTALLATION_FORBIDDEN',
          });
        }
        const portalActor = { id: session.inviteId, email: session.contactEmail, role: session.role };
        const doc = store.mutate((s) => storeVaultDocument(s, portalActor, body));
        return sendJson(res, 201, { document: doc });
      }

      // --- ADMIN / INTERNAL AUTHENTICATED API ROUTES ---
      const actor = parseActor(req);

      if (method === 'GET' && pathname === '/api/overview') {
        requirePerm(actor, 'overview:read');
        const year = Number(parsedUrl.searchParams.get('year') || 2026);
        return sendJson(res, 200, {
          overview: computePortfolioOverview(store.getState(), actor, year),
          cnCatalog: serializeCnCatalog(),
          freeAllocationSchedule: Object.fromEntries(
            Object.entries(FREE_ALLOCATION_FACTOR_BPS).map(([k, v]) => [k, v.toString()])
          ),
          governance: store.getState().governance,
        });
      }

      if (method === 'GET' && pathname === '/api/reference/cn-catalog') {
        requirePerm(actor, 'overview:read');
        return sendJson(res, 200, { cnCatalog: serializeCnCatalog() });
      }

      if (method === 'POST' && pathname === '/api/calculate') {
        requirePerm(actor, 'overview:read');
        const body = await readJsonBody(req);
        const result = calculateEmbeddedEmissions(body);
        return sendJson(res, 200, { calculation: result });
      }

      if (method === 'POST' && pathname === '/api/validate-eori') {
        requirePerm(actor, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateEori(body.eori));
      }

      // --- IMPORTERS ---
      if (method === 'GET' && pathname === '/api/importers') {
        requirePerm(actor, 'importers:read');
        const year = Number(parsedUrl.searchParams.get('year') || 2026);
        const state = store.getState();
        const importers = (state.importers || [])
          .filter((i) => canAccessMemberState(actor, i.memberState))
          .map((i) => ({
            ...i,
            deMinimis: evaluateDeMinimis(state.imports, i.id, year),
            certificateAccount: evaluateCertificateAccount(
              state.certificateTransactions,
              state.imports,
              i.id,
              year,
              BigInt(i.holdingThresholdBps || '5000')
            ),
            customsGate: evaluateCustomsGate(state, { importerId: i.id, reportingYear: year }),
          }));
        return sendJson(res, 200, { importers });
      }

      if (method === 'POST' && pathname === '/api/importers') {
        requirePerm(actor, 'importers:write');
        const body = await readJsonBody(req);
        const eoriCheck = validateEori(body.eori);
        if (eoriCheck.valid) enforceMemberState(actor, eoriCheck.memberState);
        const importer = store.mutate((s) => registerImporter(s, actor, body));
        emitLive('importer.registered', { importerId: importer.id, eori: importer.eori });
        return sendJson(res, 201, { importer });
      }

      // --- INSTALLATIONS & EMISSIONS DISCLOSURES ---
      if (method === 'GET' && pathname === '/api/installations') {
        requirePerm(actor, 'installations:read');
        return sendJson(res, 200, {
          installations: store.getState().installations || [],
          disclosures: store.getState().emissionsDisclosures || [],
        });
      }

      if (method === 'POST' && pathname === '/api/installations') {
        requirePerm(actor, 'installations:write');
        const body = await readJsonBody(req);
        const installation = store.mutate((s) => registerInstallation(s, actor, body));
        emitLive('installation.registered', { installationId: installation.id });
        return sendJson(res, 201, { installation });
      }

      if (method === 'POST' && pathname === '/api/emissions') {
        requirePerm(actor, 'emissions:write');
        const body = await readJsonBody(req);
        const disclosure = store.mutate((s) => submitEmissionsDisclosure(s, actor, body));
        emitLive('emissions.submitted', { disclosureId: disclosure.id });
        return sendJson(res, 201, { disclosure });
      }

      if (method === 'POST' && /^\/api\/emissions\/([^/]+)\/verify$/.test(pathname)) {
        requirePerm(actor, 'emissions:verify');
        const disclosureId = decodeURIComponent(pathname.split('/')[3]);
        const body = await readJsonBody(req);
        const disclosure = store.mutate((s) => verifyEmissionsDisclosure(s, actor, disclosureId, body));
        emitLive('emissions.verified', { disclosureId: disclosure.id, kid: disclosure.certificate?.kid });
        return sendJson(res, 200, { disclosure });
      }

      // --- IMPORT CONSIGNMENTS ---
      if (method === 'GET' && pathname === '/api/imports') {
        requirePerm(actor, 'imports:read');
        const yearFilter = parsedUrl.searchParams.get('year');
        const imports = (store.getState().imports || []).filter((imp) => {
          if (!canAccessMemberState(actor, imp.memberState)) return false;
          if (yearFilter && Number(imp.reportingYear) !== Number(yearFilter)) return false;
          return true;
        });
        return sendJson(res, 200, { imports });
      }

      if (method === 'POST' && pathname === '/api/imports') {
        requirePerm(actor, 'imports:write');
        const body = await readJsonBody(req);
        const state = store.getState();
        const impEntity = (state.importers || []).find((i) => i.id === body.importerId || i.eori === body.eori);
        if (impEntity) enforceMemberState(actor, impEntity.memberState);
        const result = store.mutate((s) => recordImportConsignment(s, actor, body));
        emitLive('import.recorded', {
          importId: result.consignment.id,
          eori: result.consignment.eori,
          certificatesRequired: result.consignment.certificatesRequired,
        });
        return sendJson(res, 201, result);
      }

      // --- CBAM CERTIFICATES (PURCHASE / REPURCHASE / DUAL-CONTROL SURRENDER) ---
      if (method === 'GET' && pathname === '/api/certificates') {
        requirePerm(actor, 'certificates:read');
        const year = Number(parsedUrl.searchParams.get('year') || 2026);
        const state = store.getState();
        const transactions = (state.certificateTransactions || []).filter((t) =>
          canAccessMemberState(actor, t.memberState)
        );
        const accounts = (state.importers || [])
          .filter((i) => canAccessMemberState(actor, i.memberState))
          .map((i) => ({
            importerId: i.id,
            eori: i.eori,
            memberState: i.memberState,
            legalName: i.legalName,
            ...evaluateCertificateAccount(
              state.certificateTransactions,
              state.imports,
              i.id,
              year,
              BigInt(i.holdingThresholdBps || '5000')
            ),
          }));
        return sendJson(res, 200, { transactions, accounts });
      }

      if (method === 'POST' && pathname === '/api/certificates/purchase') {
        requirePerm(actor, 'certificates:write');
        const body = await readJsonBody(req);
        const impEntity = (store.getState().importers || []).find((i) => i.id === body.importerId || i.eori === body.eori);
        if (impEntity) enforceMemberState(actor, impEntity.memberState);
        const result = store.mutate((s) => purchaseCertificates(s, actor, body));
        emitLive('certificates.purchased', {
          txnId: result.transaction.id,
          eori: result.transaction.eori,
          quantity: result.transaction.quantityCertificates,
        });
        return sendJson(res, 201, result);
      }

      if (method === 'POST' && pathname === '/api/certificates/repurchase') {
        requirePerm(actor, 'certificates:write');
        const body = await readJsonBody(req);
        const impEntity = (store.getState().importers || []).find((i) => i.id === body.importerId || i.eori === body.eori);
        if (impEntity) enforceMemberState(actor, impEntity.memberState);
        const result = store.mutate((s) => repurchaseCertificates(s, actor, body));
        emitLive('certificates.repurchased', {
          txnId: result.transaction.id,
          eori: result.transaction.eori,
          quantity: result.transaction.quantityCertificates,
        });
        return sendJson(res, 201, result);
      }

      if (method === 'POST' && pathname === '/api/certificates/surrender') {
        requirePerm(actor, 'certificates:write');
        const body = await readJsonBody(req);
        const impEntity = (store.getState().importers || []).find((i) => i.id === body.importerId || i.eori === body.eori);
        if (impEntity) enforceMemberState(actor, impEntity.memberState);
        const transaction = store.mutate((s) => submitSurrender(s, actor, body));
        return sendJson(res, 201, { transaction });
      }

      if (method === 'POST' && /^\/api\/certificates\/surrender\/([^/]+)\/certify$/.test(pathname)) {
        requirePerm(actor, 'certificates:surrender');
        const surrenderId = decodeURIComponent(pathname.split('/')[4]);
        const txn = (store.getState().certificateTransactions || []).find((t) => t.id === surrenderId);
        if (txn) enforceMemberState(actor, txn.memberState);
        const result = store.mutate((s) => certifySurrender(s, actor, surrenderId));
        emitLive('certificates.surrendered', {
          surrenderId: result.transaction.id,
          eori: result.transaction.eori,
          quantity: result.transaction.quantityCertificates,
        });
        return sendJson(res, 200, result);
      }

      // --- DECLARATIONS & EU REGISTRY XML ---
      if (method === 'GET' && pathname === '/api/declarations') {
        requirePerm(actor, 'declarations:read');
        const declarations = (store.getState().declarations || []).filter((d) =>
          canAccessMemberState(actor, d.memberState)
        );
        return sendJson(res, 200, { declarations });
      }

      if (method === 'POST' && pathname === '/api/declarations') {
        requirePerm(actor, 'declarations:write');
        const body = await readJsonBody(req);
        const impEntity = (store.getState().importers || []).find((i) => i.id === body.importerId || i.eori === body.eori);
        if (impEntity) enforceMemberState(actor, impEntity.memberState);
        const declaration = store.mutate((s) => draftDeclaration(s, actor, body));
        return sendJson(res, 201, { declaration });
      }

      if (method === 'POST' && /^\/api\/declarations\/([^/]+)\/certify$/.test(pathname)) {
        requirePerm(actor, 'declarations:certify');
        const declarationId = decodeURIComponent(pathname.split('/')[3]);
        const existing = (store.getState().declarations || []).find((d) => d.id === declarationId);
        if (existing) enforceMemberState(actor, existing.memberState);
        const declaration = store.mutate((s) => certifyDeclaration(s, actor, declarationId));
        emitLive('declaration.certified', {
          declarationId: declaration.id,
          eori: declaration.eori,
          reportingYear: declaration.reportingYear,
        });
        return sendJson(res, 200, { declaration });
      }

      if (method === 'GET' && /^\/api\/declarations\/([^/]+)\/xml$/.test(pathname)) {
        requirePerm(actor, 'exports:read');
        const declarationId = decodeURIComponent(pathname.split('/')[3]);
        const existing = (store.getState().declarations || []).find((d) => d.id === declarationId);
        if (existing) enforceMemberState(actor, existing.memberState);
        const xml = exportDeclarationXml(store.getState(), declarationId);
        return sendRaw(res, 200, MIME_TYPES['.xml'], xml);
      }

      // --- CUSTOMS CLEARANCE GATE ---
      if (method === 'GET' && pathname === '/api/customs-gate') {
        requirePerm(actor, 'overview:read');
        const gate = evaluateCustomsGate(store.getState(), {
          importerId: parsedUrl.searchParams.get('importerId'),
          eori: parsedUrl.searchParams.get('eori'),
          reportingYear: parsedUrl.searchParams.get('year') || 2026,
          cnCode: parsedUrl.searchParams.get('cnCode') || undefined,
          netMassKg: parsedUrl.searchParams.get('netMassKg') || undefined,
        });
        if (gate.memberState) enforceMemberState(actor, gate.memberState);
        return sendJson(res, 200, { gate });
      }

      // --- WAIVERS, FREEZE & POSTURE RADAR ---
      if (method === 'GET' && pathname === '/api/waivers') {
        requirePerm(actor, 'waivers:read');
        const waivers = (store.getState().waivers || []).filter((w) =>
          canAccessMemberState(actor, w.memberState)
        );
        return sendJson(res, 200, { waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        requirePerm(actor, 'waivers:write');
        const body = await readJsonBody(req);
        const impEntity = (store.getState().importers || []).find((i) => i.id === body.importerId || i.eori === body.eori);
        if (impEntity) enforceMemberState(actor, impEntity.memberState);
        const waiver = store.mutate((s) => requestWaiver(s, actor, body));
        return sendJson(res, 201, { waiver });
      }

      if (method === 'POST' && /^\/api\/waivers\/([^/]+)\/approve$/.test(pathname)) {
        requirePerm(actor, 'waivers:approve');
        const waiverId = decodeURIComponent(pathname.split('/')[3]);
        const w = (store.getState().waivers || []).find((x) => x.id === waiverId);
        if (w) enforceMemberState(actor, w.memberState);
        const waiver = store.mutate((s) => approveWaiver(s, actor, waiverId));
        emitLive('waiver.approved', { waiverId: waiver.id, eori: waiver.eori });
        return sendJson(res, 200, { waiver });
      }

      if (method === 'POST' && /^\/api\/waivers\/([^/]+)\/revoke$/.test(pathname)) {
        requirePerm(actor, 'waivers:approve');
        const waiverId = decodeURIComponent(pathname.split('/')[3]);
        const w = (store.getState().waivers || []).find((x) => x.id === waiverId);
        if (w) enforceMemberState(actor, w.memberState);
        const body = await readJsonBody(req);
        const waiver = store.mutate((s) => revokeWaiver(s, actor, waiverId, body.reason));
        return sendJson(res, 200, { waiver });
      }

      if (method === 'POST' && pathname === '/api/governance/freeze') {
        requirePerm(actor, 'governance:freeze');
        const body = await readJsonBody(req);
        const governance = store.mutate((s) => toggleFreeze(s, actor, body));
        emitLive('governance.freeze_updated', governance);
        return sendJson(res, 200, { governance });
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        requirePerm(actor, 'radar:run');
        const body = await readJsonBody(req);
        const run = store.mutate((s) => runPostureRadar(s, actor, body));
        emitLive('radar.completed', { radarRunId: run.id, blockedImporters: run.blockedImporters });
        return sendJson(res, 200, { radarRun: run });
      }

      if (method === 'GET' && pathname === '/api/radar/runs') {
        requirePerm(actor, 'overview:read');
        return sendJson(res, 200, { radarRuns: store.getState().radarRuns || [] });
      }

      // --- 7-YEAR AES-256-GCM AAD EVIDENCE VAULT ---
      if (method === 'GET' && pathname === '/api/vault') {
        requirePerm(actor, 'vault:read');
        const vault = store.getState().vault || { documents: [], keks: [] };
        const documents = (vault.documents || [])
          .filter((d) => canAccessMemberState(actor, d.memberState))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, {
          activeKekId: vault.activeKekId,
          kekCount: (vault.keks || []).length,
          documents,
        });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        requirePerm(actor, 'vault:write');
        const body = await readJsonBody(req);
        const ms = body.memberState || (store.getState().importers || []).find((i) => i.id === body.importerId)?.memberState || 'DE';
        enforceMemberState(actor, ms);
        const document = store.mutate((s) => storeVaultDocument(s, actor, { ...body, memberState: ms }));
        return sendJson(res, 201, { document });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        requirePerm(actor, 'vault:rotate');
        const result = store.mutate((s) => rotateVaultKek(s, actor));
        return sendJson(res, 200, result);
      }

      if (method === 'GET' && /^\/api\/vault\/([^/]+)\/decrypt$/.test(pathname)) {
        requirePerm(actor, 'vault:decrypt');
        const docId = decodeURIComponent(pathname.split('/')[3]);
        const doc = (store.getState().vault?.documents || []).find((d) => d.id === docId);
        if (doc) enforceMemberState(actor, doc.memberState);
        const result = store.mutate((s) => decryptVaultDocument(s, actor, docId));
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && /^\/api\/vault\/([^/]+)\/legal-hold$/.test(pathname)) {
        requirePerm(actor, 'vault:hold');
        const docId = decodeURIComponent(pathname.split('/')[3]);
        const doc = (store.getState().vault?.documents || []).find((d) => d.id === docId);
        if (doc) enforceMemberState(actor, doc.memberState);
        const body = await readJsonBody(req);
        const document = store.mutate((s) => setLegalHold(s, actor, docId, body.legalHold, body.reason));
        return sendJson(res, 200, { document });
      }

      if (method === 'POST' && /^\/api\/vault\/([^/]+)\/shred$/.test(pathname)) {
        requirePerm(actor, 'vault:shred');
        const docId = decodeURIComponent(pathname.split('/')[3]);
        const doc = (store.getState().vault?.documents || []).find((d) => d.id === docId);
        if (doc) enforceMemberState(actor, doc.memberState);
        const document = store.mutate((s) => shredVaultDocument(s, actor, docId));
        return sendJson(res, 200, { document });
      }

      // --- PORTAL ADMIN (INVITES & INSTANT JTI REVOCATION) ---
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requirePerm(actor, 'portal:admin');
        const invites = (store.getState().portalInvites || []).map((i) => ({
          id: i.id,
          role: i.role,
          organizationName: i.organizationName,
          contactEmail: i.contactEmail,
          installationIds: i.installationIds,
          active: i.active,
          createdAt: i.createdAt,
        }));
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        requirePerm(actor, 'portal:admin');
        const body = await readJsonBody(req);
        const role = String(body.role || 'NON_EU_PRODUCER').toUpperCase();
        if (!['NON_EU_PRODUCER', 'ACCREDITED_VERIFIER'].includes(role)) {
          return sendJson(res, 400, { error: 'Invalid portal role', code: 'INVALID_PORTAL_ROLE' });
        }
        const pin = String(body.pin || Math.floor(100000 + Math.random() * 899999));
        const invite = store.mutate((s) => {
          const rec = {
            id: body.id || randomId('inv'),
            role,
            organizationName: String(body.organizationName || 'External CBAM Partner').trim(),
            contactEmail: String(body.contactEmail || 'partner@producer.example').trim(),
            installationIds: Array.isArray(body.installationIds) ? body.installationIds : [],
            pinHash: hashPin(pin),
            active: true,
            createdAt: new Date().toISOString(),
          };
          s.portalInvites.push(rec);
          appendAudit(s, {
            action: 'portal.invite_created',
            actor,
            targetId: rec.id,
            details: { role: rec.role, installationIds: rec.installationIds },
          });
          return rec;
        });
        return sendJson(res, 201, {
          invite: {
            id: invite.id,
            role: invite.role,
            organizationName: invite.organizationName,
            installationIds: invite.installationIds,
            pin,
          },
        });
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        requirePerm(actor, 'portal:admin');
        const body = await readJsonBody(req);
        if (!body.jti) {
          return sendJson(res, 400, { error: 'jti is required', code: 'MISSING_JTI' });
        }
        store.mutate((s) => {
          if (!s.security.revokedPortalJtis.includes(body.jti)) {
            s.security.revokedPortalJtis.push(body.jti);
          }
          appendAudit(s, {
            action: 'portal.token_revoked',
            actor,
            targetId: body.jti,
            details: { reason: body.reason || 'Manual revocation' },
          });
        });
        return sendJson(res, 200, { revoked: true, jti: body.jti });
      }

      // --- WEBHOOKS & KEYS ---
      if (method === 'GET' && pathname === '/api/webhooks') {
        requirePerm(actor, 'webhooks:read');
        const state = store.getState();
        return sendJson(res, 200, {
          webhooks: state.webhooks || [],
          deliveries: (state.webhookDeliveries || []).slice(-50),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requirePerm(actor, 'webhooks:write');
        const body = await readJsonBody(req);
        const webhook = store.mutate((s) =>
          createWebhookEndpoint(s, actor, body, { allowLocalhost: allowLocalhostWebhooks })
        );
        return sendJson(res, 201, { webhook });
      }

      if (method === 'POST' && /^\/api\/webhooks\/([^/]+)\/rotate$/.test(pathname)) {
        requirePerm(actor, 'webhooks:write');
        const whId = decodeURIComponent(pathname.split('/')[3]);
        const webhook = store.mutate((s) => rotateWebhookSecret(s, actor, whId));
        return sendJson(res, 200, { webhook });
      }

      if (method === 'POST' && /^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/.test(pathname)) {
        requirePerm(actor, 'webhooks:write');
        const deliveryId = decodeURIComponent(pathname.split('/')[4]);
        const delivery = await replayDelivery(store.getState(), actor, deliveryId, {
          allowLocalhost: allowLocalhostWebhooks,
        });
        store.save();
        return sendJson(res, 200, { delivery });
      }

      if (method === 'POST' && pathname === '/api/security/rotate-jwks') {
        requirePerm(actor, 'keys:rotate');
        const jwks = store.mutate((s) => rotateSigningKeys(s, actor));
        return sendJson(res, 200, { jwks });
      }

      // --- EXPORTS (RAW UTF-8 BOM CSV + XSS-SAFE A4 HTML DOSSIER) ---
      if (method === 'GET' && pathname === '/api/exports/imports.csv') {
        requirePerm(actor, 'exports:read');
        const csv = exportImportsCsv(store.getState(), actor);
        return sendRaw(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="cbamforge-imports.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/certificates.csv') {
        requirePerm(actor, 'exports:read');
        const csv = exportCertificatesCsv(store.getState(), actor);
        return sendRaw(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="cbamforge-certificates.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/installations.csv') {
        requirePerm(actor, 'exports:read');
        const csv = exportInstallationsCsv(store.getState());
        return sendRaw(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="cbamforge-installations.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/dossier.html') {
        requirePerm(actor, 'exports:read');
        const year = Number(parsedUrl.searchParams.get('year') || 2026);
        const html = exportDossierHtml(store.getState(), actor, year);
        return sendRaw(res, 200, MIME_TYPES['.html'], html);
      }

      // --- TAMPER-EVIDENT AUDIT LOG ---
      if (method === 'GET' && pathname === '/api/audit') {
        requirePerm(actor, 'audit:read');
        const state = store.getState();
        const verification = verifyAuditChain(state.auditLog || []);
        const entries = (state.auditLog || []).filter(
          (e) => !e.memberState || canAccessMemberState(actor, e.memberState)
        );
        return sendJson(res, 200, { verification, entries: entries.slice(-200) });
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      const code = err.code || 'INTERNAL_ERROR';
      return sendJson(res, status, {
        error: err.message || 'Internal server error',
        code,
        ...(err.retryAfterSeconds ? { retryAfterSeconds: err.retryAfterSeconds } : {}),
      });
    }
  });

  return {
    server,
    store,
    sseHub,
    start(port = Number(process.env.PORT || 3092), host = '127.0.0.1') {
      return new Promise((resolve) => {
        server.listen(port, host, () => {
          const addr = server.address();
          resolve({ port: addr.port, host, url: `http://${host}:${addr.port}` });
        });
      });
    },
    stop() {
      return new Promise((resolve) => {
        sseHub.closeAll();
        server.close(() => resolve());
      });
    },
  };
}

if (require.main === module) {
  const app = createApp();
  app.start().then((info) => {
    console.log(`CBAMForge EU 2023/956 Studio listening on ${info.url}`);
  });
}

module.exports = { createApp };
