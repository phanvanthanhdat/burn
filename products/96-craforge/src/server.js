'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const {
  assertNoPrototypePollution,
  hasPermission,
  canAccessMemberState,
  securityHeaders,
  getJwks,
  rotateSigningKeys,
  verifyCertificateOffline,
  verifyPortalToken,
  verifyAuditChain,
  appendAudit,
} = require('./security');
const {
  ANNEX_I_REQUIREMENTS,
  ANNEX_III_CLASS_I_CATEGORIES,
  ANNEX_III_CLASS_II_CATEGORIES,
  ANNEX_IV_CRITICAL_CATEGORIES,
  ART2_EXCLUSION_REGIMES,
  classifyProduct,
  evaluateEnisaSla,
} = require('./cra-engine');
const {
  registerProduct,
  createOrUpdateAssessment,
  verifyAssessment,
  registerRelease,
  updateReleaseSbom,
  sealReleaseDoc,
  registerEnisaReport,
  advanceEnisaStage,
  certifyEnisaReport,
  submitCvdReport,
  triageCvdReport,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  evaluateCraGate,
  setGovernanceFreeze,
  runPostureRadar,
  createPortalInvite,
  loginPortal,
  revokePortalInvite,
  getZeroLeakagePortalWorkspace,
  submitPortalResponse,
} = require('./compliance-engine');
const {
  sanitizeVaultMeta,
  storeVaultDocument,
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
  exportProductsCsv,
  exportEnisaReportsCsv,
  exportSbomComponentsCsv,
  exportAuditCsv,
  exportEnisaSrpXml,
  exportCycloneDxJson,
  exportEuDocPackHtml,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const STATIC_MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
};

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

function sendText(res, status, contentType, text, extraHeaders = {}) {
  const buf = Buffer.from(text, 'utf8');
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...extraHeaders,
  });
  res.end(buf);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > 2 * 1024 * 1024) {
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

function resolveActor(req) {
  const role = String(req.headers['x-role'] || 'ADMIN').trim().toUpperCase();
  const id = String(req.headers['x-actor-id'] || `user_${role.toLowerCase()}`).trim();
  let memberStateScope = req.headers['x-member-state-scope']
    ? String(req.headers['x-member-state-scope']).trim().toUpperCase()
    : null;
  if (!memberStateScope && role === 'DE_MSA_LIAISON') {
    memberStateScope = 'DE';
  }
  return { id, role, memberStateScope: memberStateScope || 'ALL' };
}

function requirePerm(actor, perm) {
  if (!hasPermission(actor.role, perm)) {
    const err = new Error(`Role "${actor.role}" lacks permission "${perm}"`);
    err.status = 403;
    err.code = 'RBAC_FORBIDDEN';
    throw err;
  }
}

function serveStaticFile(res, filename) {
  const safeName = path.basename(filename);
  const fullPath = path.join(PUBLIC_DIR, safeName);
  if (!fs.existsSync(fullPath)) {
    return sendJson(res, 404, { error: 'Static asset not found', code: 'NOT_FOUND' });
  }
  const ext = path.extname(safeName);
  const body = fs.readFileSync(fullPath);
  const headers = {
    ...securityHeaders(),
    'Content-Type': STATIC_MIME[ext] || 'application/octet-stream',
    'Content-Length': body.length,
  };
  if (safeName === 'widget.js') {
    headers['Access-Control-Allow-Origin'] = '*';
  }
  res.writeHead(200, headers);
  res.end(body);
}

function createApp(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'craforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  function emitLive(eventName, payload) {
    sseHub.broadcast(eventName, payload);
    const state = store.getState();
    dispatchEvent(state, eventName, payload, { allowLoopback: allowLoopbackWebhooks })
      .then(() => store.save())
      .catch(() => {});
  }

  function buildOverview(state, actor) {
    const products = (state.products || []).filter((p) => canAccessMemberState(actor, p.memberState));
    const gates = products.map((p) => evaluateCraGate(state, p.id));
    const passingProducts = gates.filter((g) => g.decision === 'PASS').length;
    const blockedProducts = gates.filter((g) => g.decision === 'BLOCKED').length;
    const releases = (state.releases || []).filter((r) => canAccessMemberState(actor, r.memberState));
    const sealedDocs = releases.filter((r) => r.docStatus === 'SEALED_CE_MARKED').length;
    const enisaReports = (state.enisaReports || []).filter((r) => canAccessMemberState(actor, r.memberState));
    const openEnisa = enisaReports.filter((r) => r.status !== 'CERTIFIED_CLOSED');
    const overdueEnisa = openEnisa.filter((r) => evaluateEnisaSla(r).slaBreached).length;
    const unpatchedKevs = releases.reduce((acc, r) => acc + ((r.sbom && r.sbom.unpatchedKevCount) || 0), 0);
    const maxFineCapCents = products.reduce((max, p) => {
      const cap = BigInt(p.fineExposure.tier1AnnexIAndArt14CapCents || '0');
      return cap > max ? cap : max;
    }, 0n);

    return {
      product: 'CRAForge',
      regulation: 'EU Cyber Resilience Act (EU 2024/2847)',
      governance: state.governance,
      kpis: {
        totalProducts: products.length,
        passingProducts,
        blockedProducts,
        sealedEuDocs: sealedDocs,
        openEnisaReports: openEnisa.length,
        overdueEnisaReports: overdueEnisa,
        unpatchedKevs,
        maxTier1FineCapEurCents: maxFineCapCents.toString(),
        vaultDocuments: ((state.vault && state.vault.documents) || []).filter(
          (d) => d.status === 'ACTIVE' && canAccessMemberState(actor, d.memberState)
        ).length,
      },
      gates,
      lastRadarRun: state.lastRadarRun,
    };
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://127.0.0.1');
      const pathname = url.pathname;
      const method = req.method.toUpperCase();

      // Static routes
      if (method === 'GET' && pathname === '/') return serveStaticFile(res, 'index.html');
      if (method === 'GET' && pathname === '/portal') return serveStaticFile(res, 'portal.html');
      if (method === 'GET' && ['/styles.css', '/app.js', '/portal.js', '/widget.js'].includes(pathname)) {
        return serveStaticFile(res, pathname.slice(1));
      }

      // Public endpoints
      if (method === 'GET' && pathname === '/api/health') {
        const state = store.getState();
        const audit = verifyAuditChain(state.auditLog);
        return sendJson(res, 200, {
          ok: true,
          service: 'CRAForge',
          version: '1.0.0',
          regulation: 'EU 2024/2847',
          auditChainValid: audit.valid,
          auditEntries: audit.count,
        });
      }

      if (method === 'GET' && pathname === '/.well-known/craforge-keys.json') {
        return sendJson(res, 200, getJwks(store.getState()));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const state = store.getState();
        const gates = (state.products || []).map((p) => evaluateCraGate(state, p.id));
        const sealedDocs = (state.releases || []).filter((r) => r.docStatus === 'SEALED_CE_MARKED').length;
        const activeEnisa = (state.enisaReports || []).filter((r) => r.status !== 'CERTIFIED_CLOSED').length;
        return sendJson(
          res,
          200,
          {
            service: 'CRAForge',
            regulation: 'EU Cyber Resilience Act (EU 2024/2847)',
            totalProducts: gates.length,
            passingProducts: gates.filter((g) => g.decision === 'PASS').length,
            sealedEuDocs: sealedDocs,
            activeEnisaReports: activeEnisa,
            globalFreeze: Boolean(state.governance && state.governance.globalFreeze),
            updatedAt: new Date().toISOString(),
          },
          { 'Access-Control-Allow-Origin': '*' }
        );
      }

      if (method === 'GET' && pathname === '/api/catalog') {
        return sendJson(res, 200, {
          annexI: ANNEX_I_REQUIREMENTS,
          annexIIIClassI: ANNEX_III_CLASS_I_CATEGORIES,
          annexIIIClassII: ANNEX_III_CLASS_II_CATEGORIES,
          annexIVCritical: ANNEX_IV_CRITICAL_CATEGORIES,
          exclusions: ART2_EXCLUSION_REGIMES,
        });
      }

      if (method === 'POST' && pathname === '/api/classify-preview') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, classifyProduct(body));
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const jwks = getJwks(store.getState());
        const result = verifyCertificateOffline(body.certificate, body.expectedPrefix || null, jwks);
        return sendJson(res, 200, result);
      }

      // External Portal endpoints (Zero-Leakage CRXP1)
      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const session = store.mutate((st) => loginPortal(st, body.inviteId, body.pin));
        return sendJson(res, 200, session);
      }

      if (pathname.startsWith('/api/portal/') && !pathname.startsWith('/api/portal/invites')) {
        const authHdr = String(req.headers.authorization || '');
        const token = authHdr.startsWith('Bearer ') ? authHdr.slice(7).trim() : '';
        const verified = verifyPortalToken(store.getState(), token);
        if (!verified.valid) {
          return sendJson(res, 401, { error: 'Portal authentication failed', code: verified.code });
        }
        if (method === 'GET' && pathname === '/api/portal/workspace') {
          return sendJson(res, 200, getZeroLeakagePortalWorkspace(store.getState(), verified));
        }
        if (method === 'POST' && pathname === '/api/portal/responses') {
          const body = await readJsonBody(req);
          const created = store.mutate((st) => submitPortalResponse(st, verified, body));
          emitLive('portal.submission', { productId: verified.payload.productId, partnerRole: verified.payload.partnerRole, id: created.id });
          return sendJson(res, 201, created);
        }
      }

      // Authenticated internal routes
      const actor = resolveActor(req);

      if (method === 'GET' && pathname === '/api/events') {
        requirePerm(actor, 'overview:read');
        return sseHub.subscribe(req, res);
      }

      if (method === 'GET' && pathname === '/api/overview') {
        requirePerm(actor, 'overview:read');
        return sendJson(res, 200, buildOverview(store.getState(), actor));
      }

      if (method === 'GET' && pathname === '/api/cra-gate') {
        requirePerm(actor, 'products:read');
        const productId = url.searchParams.get('productId');
        const releaseId = url.searchParams.get('releaseId') || null;
        if (!productId) {
          return sendJson(res, 400, { error: 'productId query parameter is required', code: 'MISSING_PRODUCT_ID' });
        }
        const state = store.getState();
        const product = (state.products || []).find((p) => p.id === productId);
        if (!product) return sendJson(res, 404, { error: `Product ${productId} not found`, code: 'PRODUCT_NOT_FOUND' });
        if (!canAccessMemberState(actor, product.memberState)) {
          return sendJson(res, 403, { error: 'Cross-Member-State gate read denied', code: 'MEMBER_STATE_SCOPE_VIOLATION' });
        }
        return sendJson(res, 200, evaluateCraGate(state, productId, releaseId));
      }

      // Products (PDEs)
      if (method === 'GET' && pathname === '/api/products') {
        requirePerm(actor, 'products:read');
        const state = store.getState();
        const items = (state.products || [])
          .filter((p) => canAccessMemberState(actor, p.memberState))
          .map((p) => ({ ...p, gate: evaluateCraGate(state, p.id) }));
        return sendJson(res, 200, { products: items });
      }

      if (method === 'POST' && pathname === '/api/products') {
        requirePerm(actor, 'products:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => registerProduct(st, body, actor));
        emitLive('product.registered', { productId: created.id, riskClass: created.classification.riskClass });
        return sendJson(res, 201, created);
      }

      // Annex I Assessments
      if (method === 'GET' && pathname === '/api/assessments') {
        requirePerm(actor, 'assessments:read');
        const items = (store.getState().assessments || []).filter((a) => canAccessMemberState(actor, a.memberState));
        return sendJson(res, 200, { assessments: items });
      }

      if (method === 'POST' && pathname === '/api/assessments') {
        requirePerm(actor, 'assessments:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => createOrUpdateAssessment(st, body, actor));
        emitLive('assessment.created', { assessmentId: created.id, productId: created.productId });
        return sendJson(res, 201, created);
      }

      const verifyAsmMatch = pathname.match(/^\/api\/assessments\/([^/]+)\/verify$/);
      if (method === 'POST' && verifyAsmMatch) {
        requirePerm(actor, 'assessments:verify');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => verifyAssessment(st, decodeURIComponent(verifyAsmMatch[1]), body, actor));
        emitLive('assessment.verified', { assessmentId: result.assessment.id, productId: result.assessment.productId });
        return sendJson(res, 200, result);
      }

      // Releases, SBOM & EU DoC Sealing
      if (method === 'GET' && pathname === '/api/releases') {
        requirePerm(actor, 'releases:read');
        const items = (store.getState().releases || []).filter((r) => canAccessMemberState(actor, r.memberState));
        return sendJson(res, 200, { releases: items });
      }

      if (method === 'POST' && pathname === '/api/releases') {
        requirePerm(actor, 'releases:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => registerRelease(st, body, actor));
        emitLive('release.registered', { releaseId: created.id, productId: created.productId, version: created.version });
        return sendJson(res, 201, created);
      }

      const relSbomMatch = pathname.match(/^\/api\/releases\/([^/]+)\/sbom$/);
      if (method === 'PUT' && relSbomMatch) {
        requirePerm(actor, 'releases:write');
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => updateReleaseSbom(st, decodeURIComponent(relSbomMatch[1]), body, actor));
        emitLive('release.sbom_updated', { releaseId: updated.id, unpatchedKevCount: updated.sbom.unpatchedKevCount });
        return sendJson(res, 200, updated);
      }

      const relSealMatch = pathname.match(/^\/api\/releases\/([^/]+)\/seal$/);
      if (method === 'POST' && relSealMatch) {
        requirePerm(actor, 'releases:seal');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => sealReleaseDoc(st, decodeURIComponent(relSealMatch[1]), body, actor));
        emitLive('doc.sealed', { releaseId: result.release.id, euDocNumber: result.release.euDocNumber });
        return sendJson(res, 200, result);
      }

      const relCdxMatch = pathname.match(/^\/api\/releases\/([^/]+)\/cyclonedx\.json$/);
      if (method === 'GET' && relCdxMatch) {
        requirePerm(actor, 'exports:read');
        const cdx = exportCycloneDxJson(store.getState(), decodeURIComponent(relCdxMatch[1]), actor);
        return sendJson(res, 200, cdx);
      }

      // Art. 14 ENISA SRP Reports
      if (method === 'GET' && pathname === '/api/enisa-reports') {
        requirePerm(actor, 'enisa:read');
        const items = (store.getState().enisaReports || [])
          .filter((r) => canAccessMemberState(actor, r.memberState))
          .map((r) => ({ ...r, sla: evaluateEnisaSla(r) }));
        return sendJson(res, 200, { reports: items });
      }

      if (method === 'POST' && pathname === '/api/enisa-reports') {
        requirePerm(actor, 'enisa:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => registerEnisaReport(st, body, actor));
        emitLive('enisa.opened', { reportId: created.id, srpReference: created.srpReference });
        return sendJson(res, 201, created);
      }

      const enisaStageMatch = pathname.match(/^\/api\/enisa-reports\/([^/]+)\/stage$/);
      if (method === 'POST' && enisaStageMatch) {
        requirePerm(actor, 'enisa:write');
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => advanceEnisaStage(st, decodeURIComponent(enisaStageMatch[1]), body, actor));
        emitLive('enisa.stage_advanced', { reportId: updated.id, status: updated.status });
        return sendJson(res, 200, updated);
      }

      const enisaCertMatch = pathname.match(/^\/api\/enisa-reports\/([^/]+)\/certify$/);
      if (method === 'POST' && enisaCertMatch) {
        requirePerm(actor, 'enisa:certify');
        const result = store.mutate((st) => certifyEnisaReport(st, decodeURIComponent(enisaCertMatch[1]), actor));
        emitLive('enisa.certified', { reportId: result.report.id, srpReference: result.report.srpReference });
        return sendJson(res, 200, result);
      }

      const enisaXmlMatch = pathname.match(/^\/api\/enisa-reports\/([^/]+)\/srp\.xml$/);
      if (method === 'GET' && enisaXmlMatch) {
        requirePerm(actor, 'exports:read');
        const xml = exportEnisaSrpXml(store.getState(), decodeURIComponent(enisaXmlMatch[1]), actor);
        return sendText(res, 200, 'application/xml; charset=utf-8', xml);
      }

      // CVD Disclosures
      if (method === 'GET' && pathname === '/api/cvd') {
        requirePerm(actor, 'cvd:read');
        const items = (store.getState().cvdReports || []).filter((c) => canAccessMemberState(actor, c.memberState));
        return sendJson(res, 200, { disclosures: items });
      }

      if (method === 'POST' && pathname === '/api/cvd') {
        requirePerm(actor, 'cvd:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => submitCvdReport(st, body, actor));
        emitLive('cvd.submitted', { cvdId: created.id, productId: created.productId });
        return sendJson(res, 201, created);
      }

      const cvdTriageMatch = pathname.match(/^\/api\/cvd\/([^/]+)\/triage$/);
      if (method === 'POST' && cvdTriageMatch) {
        requirePerm(actor, 'cvd:write');
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => triageCvdReport(st, decodeURIComponent(cvdTriageMatch[1]), body, actor));
        return sendJson(res, 200, updated);
      }

      // Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        requirePerm(actor, 'waivers:read');
        const items = (store.getState().waivers || []).filter((w) => canAccessMemberState(actor, w.memberState));
        return sendJson(res, 200, { waivers: items });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        requirePerm(actor, 'waivers:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => requestWaiver(st, body, actor));
        return sendJson(res, 201, created);
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        requirePerm(actor, 'waivers:approve');
        const result = store.mutate((st) => approveWaiver(st, decodeURIComponent(waiverApproveMatch[1]), actor));
        return sendJson(res, 200, result);
      }

      const waiverRevokeMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && waiverRevokeMatch) {
        requirePerm(actor, 'waivers:approve');
        const result = store.mutate((st) => revokeWaiver(st, decodeURIComponent(waiverRevokeMatch[1]), actor));
        return sendJson(res, 200, result);
      }

      // Governance Freeze & 24h Posture Radar
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        requirePerm(actor, 'governance:freeze');
        const body = await readJsonBody(req);
        const gov = store.mutate((st) => setGovernanceFreeze(st, body, actor));
        emitLive('governance.freeze', gov);
        return sendJson(res, 200, gov);
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        requirePerm(actor, 'radar:run');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => runPostureRadar(st, body, actor));
        emitLive('radar.completed', { passingProducts: result.radar.passingProducts, blockedProducts: result.radar.blockedProducts });
        return sendJson(res, 200, result);
      }

      // 10-Yr AES-256-GCM Technical Documentation Vault
      if (method === 'GET' && pathname === '/api/vault') {
        requirePerm(actor, 'vault:read');
        const state = store.getState();
        const docs = ((state.vault && state.vault.documents) || [])
          .filter((d) => canAccessMemberState(actor, d.memberState))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, { kekVersion: state.vault ? state.vault.kekVersion : 1, documents: docs });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        requirePerm(actor, 'vault:write');
        const body = await readJsonBody(req);
        const state = store.getState();
        let memberState = body.memberState;
        if (!memberState && body.productId) {
          const prod = (state.products || []).find((p) => p.id === body.productId);
          if (prod) memberState = prod.memberState;
        }
        if (!canAccessMemberState(actor, memberState || 'DE')) {
          return sendJson(res, 403, { error: 'Cross-Member-State vault write denied', code: 'MEMBER_STATE_SCOPE_VIOLATION' });
        }
        const meta = store.mutate((st) => storeVaultDocument(st, { ...body, memberState: memberState || 'DE' }, actor));
        return sendJson(res, 201, meta);
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        requirePerm(actor, 'vault:rotate');
        const resRot = store.mutate((st) => rotateVaultKek(st, actor));
        return sendJson(res, 200, resRot);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'GET' && vaultDecryptMatch) {
        requirePerm(actor, 'vault:decrypt');
        const docId = decodeURIComponent(vaultDecryptMatch[1]);
        const target = ((store.getState().vault && store.getState().vault.documents) || []).find((d) => d.id === docId);
        if (target && !canAccessMemberState(actor, target.memberState)) {
          return sendJson(res, 403, { error: 'Cross-Member-State vault decrypt denied', code: 'MEMBER_STATE_SCOPE_VIOLATION' });
        }
        const plain = store.mutate((st) => decryptVaultDocument(st, docId, actor));
        return sendJson(res, 200, plain);
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        requirePerm(actor, 'vault:hold');
        const body = await readJsonBody(req);
        const docId = decodeURIComponent(vaultHoldMatch[1]);
        const target = ((store.getState().vault && store.getState().vault.documents) || []).find((d) => d.id === docId);
        if (target && !canAccessMemberState(actor, target.memberState)) {
          return sendJson(res, 403, { error: 'Cross-Member-State vault hold denied', code: 'MEMBER_STATE_SCOPE_VIOLATION' });
        }
        const updated = store.mutate((st) => setLegalHold(st, docId, body.enabled, body.reason, actor));
        return sendJson(res, 200, updated);
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        requirePerm(actor, 'vault:shred');
        const docId = decodeURIComponent(vaultShredMatch[1]);
        const target = ((store.getState().vault && store.getState().vault.documents) || []).find((d) => d.id === docId);
        if (target && !canAccessMemberState(actor, target.memberState)) {
          return sendJson(res, 403, { error: 'Cross-Member-State vault shred denied', code: 'MEMBER_STATE_SCOPE_VIOLATION' });
        }
        const shredded = store.mutate((st) => shredVaultDocument(st, docId, actor));
        return sendJson(res, 200, shredded);
      }

      // Portal Admin Invites
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requirePerm(actor, 'portal:admin');
        const invites = (store.getState().portalInvites || [])
          .filter((i) => canAccessMemberState(actor, i.memberState))
          .map((i) => ({
            id: i.id,
            productId: i.productId,
            memberState: i.memberState,
            partnerName: i.partnerName,
            partnerRole: i.partnerRole,
            status: i.status,
            createdAt: i.createdAt,
            revokedAt: i.revokedAt || null,
          }));
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        requirePerm(actor, 'portal:admin');
        const body = await readJsonBody(req);
        const invite = store.mutate((st) => createPortalInvite(st, body, actor));
        return sendJson(res, 201, invite);
      }

      const inviteRevokeMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && inviteRevokeMatch) {
        requirePerm(actor, 'portal:admin');
        const result = store.mutate((st) => revokePortalInvite(st, decodeURIComponent(inviteRevokeMatch[1]), actor));
        return sendJson(res, 200, result);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requirePerm(actor, 'webhooks:read');
        const state = store.getState();
        return sendJson(res, 200, {
          webhooks: (state.webhooks || []).map((w) => ({
            id: w.id,
            name: w.name,
            url: w.url,
            events: w.events,
            active: w.active,
            createdAt: w.createdAt,
          })),
          deliveries: (state.webhookDeliveries || []).slice(-50),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requirePerm(actor, 'webhooks:write');
        const body = await readJsonBody(req);
        const ep = store.mutate((st) => createWebhookEndpoint(st, body, actor, { allowLoopback: allowLoopbackWebhooks }));
        return sendJson(res, 201, ep);
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        requirePerm(actor, 'webhooks:write');
        const body = await readJsonBody(req);
        const rotated = store.mutate((st) => rotateWebhookSecret(st, decodeURIComponent(whRotateMatch[1]), actor, body.graceSeconds));
        return sendJson(res, 200, rotated);
      }

      if (method === 'POST' && pathname === '/api/webhooks/test-dispatch') {
        requirePerm(actor, 'webhooks:write');
        const body = await readJsonBody(req);
        const state = store.getState();
        const deliveries = await dispatchEvent(
          state,
          body.event || 'cra.test',
          body.payload || { ping: true },
          { allowLoopback: allowLoopbackWebhooks }
        );
        store.save();
        return sendJson(res, 200, { deliveries });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requirePerm(actor, 'webhooks:write');
        const state = store.getState();
        const replayed = await replayDelivery(state, decodeURIComponent(whReplayMatch[1]), actor, {
          allowLoopback: allowLoopbackWebhooks,
        });
        store.save();
        return sendJson(res, 200, replayed);
      }

      // Signing Keys Rotation
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        requirePerm(actor, 'keys:rotate');
        const rotated = store.mutate((st) => {
          const out = rotateSigningKeys(st);
          appendAudit(st, 'SIGNING_KEY_ROTATED', actor, { activeKid: out.activeKid, totalKeys: out.totalKeys });
          return out;
        });
        return sendJson(res, 200, rotated);
      }

      // Exports (CSV + A4 EU DoC HTML)
      if (method === 'GET' && pathname === '/api/exports/products.csv') {
        requirePerm(actor, 'exports:read');
        return sendText(res, 200, 'text/csv; charset=utf-8', exportProductsCsv(store.getState(), actor));
      }

      if (method === 'GET' && pathname === '/api/exports/enisa-reports.csv') {
        requirePerm(actor, 'exports:read');
        return sendText(res, 200, 'text/csv; charset=utf-8', exportEnisaReportsCsv(store.getState(), actor));
      }

      if (method === 'GET' && pathname === '/api/exports/sbom-components.csv') {
        requirePerm(actor, 'exports:read');
        return sendText(res, 200, 'text/csv; charset=utf-8', exportSbomComponentsCsv(store.getState(), actor));
      }

      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        requirePerm(actor, 'exports:read');
        return sendText(res, 200, 'text/csv; charset=utf-8', exportAuditCsv(store.getState(), actor));
      }

      const docHtmlMatch = pathname.match(/^\/api\/exports\/eu-doc\/([^/]+)\.html$/);
      if (method === 'GET' && docHtmlMatch) {
        requirePerm(actor, 'exports:read');
        const html = exportEuDocPackHtml(store.getState(), decodeURIComponent(docHtmlMatch[1]), actor);
        return sendText(res, 200, 'text/html; charset=utf-8', html);
      }

      // Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        requirePerm(actor, 'audit:read');
        const state = store.getState();
        const verification = verifyAuditChain(state.auditLog);
        const entries = (state.auditLog || []).filter((e) => {
          const ms = (e.details && e.details.memberState) || e.memberStateScope;
          return canAccessMemberState(actor, ms);
        });
        return sendJson(res, 200, { verification, entries: entries.slice(-100) });
      }

      return sendJson(res, 404, { error: `Route ${method} ${pathname} not found`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
      });
    }
  });

  server.on('close', () => {
    sseHub.closeAll();
  });

  return { server, store, sseHub };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3096);
  const host = process.env.HOST || '127.0.0.1';
  const { server } = createApp();
  server.listen(port, host, () => {
    process.stdout.write(`CRAForge listening on http://${host}:${port}\n`);
  });
}

module.exports = { createApp };
