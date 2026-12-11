'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const { AtomicJsonStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { WebhookEngine } = require('./webhook-engine');
const {
  randomId,
  sha256Hex,
  sanitizeObject,
  generateApiKey,
  verifyToken,
  verifyPin,
  verifyEd25519Certificate,
  assertSafeWebhookUrl,
  appendAudit,
  verifyAuditChain
} = require('./security');
const { exportCycloneDxJson, exportSpdxJson, exportOpenVexJson } = require('./sbom-parser');
const { evaluateSbomLicenses, evaluateVulnerabilityForSbom, evaluateReleaseGate } = require('./policy-engine');
const {
  getLatestSbomForProduct,
  createProduct,
  ingestSbom,
  attestSbom,
  updateLicensePolicy,
  requestLicenseWaiver,
  decideLicenseWaiver,
  ingestVulnerability,
  recordEnisaEarlyWarning,
  createVexStatement,
  sealVexStatement,
  storeEvidenceBlob,
  decryptEvidenceBlob,
  rotateVaultKey,
  rotateSigningKey,
  createBuyerPortalGrant,
  revokeBuyerPortalGrant,
  buildBuyerPortalView,
  compareSbomReleases
} = require('./vault-engine');
const {
  computeCompliancePosture,
  issuePostureCertificate,
  runGovernanceSweep
} = require('./compliance-engine');
const {
  exportComponentsCsvBuffer,
  exportVexLedgerCsvBuffer,
  generateNoticeTxt,
  exportComplianceDossierHtml,
  exportPrometheusMetrics,
  exportForensicBundle
} = require('./exporters');
const { createSeedState } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 5 * 1024 * 1024; // 5MB to support large CycloneDX/SPDX SBOM uploads

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'geolocation=(), microphone=(), camera=()',
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
};

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    ...SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function sendBuffer(res, statusCode, buf, contentType, extraHeaders = {}) {
  res.writeHead(statusCode, {
    ...SECURITY_HEADERS,
    'Content-Type': contentType,
    ...extraHeaders
  });
  res.end(buf);
}

function sendText(res, statusCode, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  sendBuffer(res, statusCode, Buffer.from(String(text ?? ''), 'utf8'), contentType, extraHeaders);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Request payload exceeds 5MB limit'), { statusCode: 413, code: 'PAYLOAD_TOO_LARGE' }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        return resolve(sanitizeObject(JSON.parse(raw)));
      } catch {
        return reject(Object.assign(new Error('Invalid JSON request body'), { statusCode: 400, code: 'INVALID_JSON' }));
      }
    });
    req.on('error', (err) => reject(err));
  });
}

function serveStaticFile(res, filename, contentType, extraHeaders = {}) {
  const filePath = path.join(PUBLIC_DIR, filename);
  if (!fs.existsSync(filePath)) {
    return sendJson(res, 404, { error: 'NOT_FOUND', message: `Static asset ${filename} not found` });
  }
  const content = fs.readFileSync(filePath);
  return sendBuffer(res, 200, content, contentType, extraHeaders);
}

function createApp(options = {}) {
  const dataFile = options.dataFile !== undefined
    ? options.dataFile
    : path.join(__dirname, '..', 'data', 'sbomforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const enableDemoBootstrap = options.enableDemoBootstrap !== false;

  const store = new AtomicJsonStore(dataFile, createSeedState);
  const state = store.load();
  const sseHub = new SseHub(100);
  const webhookEngine = new WebhookEngine({ allowLoopback: allowLoopbackWebhooks });

  function persist() {
    store.save();
  }

  function authenticate(req, urlObj) {
    let rawKey = req.headers['x-api-key'];
    if (!rawKey && req.headers.authorization && req.headers.authorization.startsWith('Bearer ')) {
      rawKey = req.headers.authorization.slice(7).trim();
    }
    if (!rawKey && urlObj.searchParams.get('apiKey')) {
      rawKey = urlObj.searchParams.get('apiKey');
    }
    if (!rawKey) return null;
    const hash = sha256Hex(rawKey);
    const matched = (state.apiKeys || []).find((k) => k.active && k.hash === hash);
    if (!matched) return null;
    return {
      id: matched.id,
      label: matched.label,
      role: matched.role,
      actor: `${matched.role}:${matched.label}`
    };
  }

  function requireRole(auth, allowedRoles) {
    if (!auth) {
      throw Object.assign(new Error('Missing or invalid API key'), { statusCode: 401, code: 'UNAUTHORIZED' });
    }
    if (allowedRoles && !allowedRoles.includes(auth.role)) {
      throw Object.assign(
        new Error(`Role "${auth.role}" is not permitted for this operation (requires: ${allowedRoles.join(', ')})`),
        { statusCode: 403, code: 'FORBIDDEN' }
      );
    }
  }

  function authenticatePortalRequest(body) {
    const token = String((body && body.token) || '').trim();
    const pin = String((body && body.pin) || '').trim();
    const verified = verifyToken(token, state.crypto.portalHmacSecret, state.revokedJtis, 'SBBP1');
    if (!verified.valid) {
      throw Object.assign(new Error(verified.error), { statusCode: 401, code: verified.code });
    }
    const grant = state.portalGrants.find((g) => g.id === verified.payload.grantId && !g.revoked);
    if (!grant) {
      throw Object.assign(new Error('Portal grant not found or revoked'), { statusCode: 401, code: 'GRANT_REVOKED' });
    }
    if (!verifyPin(pin, grant.pinHash)) {
      throw Object.assign(new Error('Invalid portal PIN'), { statusCode: 401, code: 'INVALID_PIN' });
    }
    return grant;
  }

  function getPublicJwks() {
    return {
      keys: (state.crypto.signingKeys || []).map((k) => ({
        kid: k.kid,
        kty: k.kty,
        crv: k.crv,
        alg: k.alg,
        use: k.use,
        x: k.x,
        active: k.kid === state.crypto.activeSigningKid,
        createdAt: k.createdAt
      }))
    };
  }

  async function handleRequest(req, res) {
    const urlObj = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // --- Static & Public Endpoints ---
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
        return serveStaticFile(res, 'widget.js', 'application/javascript; charset=utf-8', {
          'Access-Control-Allow-Origin': '*'
        });
      }
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          service: 'SBOMForge',
          version: '1.0.0',
          org: state.org.slug,
          products: state.products.length,
          sboms: state.sboms.length,
          uptimeSec: Math.round(process.uptime())
        });
      }
      if (method === 'GET' && pathname === '/.well-known/sbomforge-keys.json') {
        return sendJson(res, 200, getPublicJwks(), { 'Access-Control-Allow-Origin': '*' });
      }
      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, exportPrometheusMetrics(state), 'text/plain; version=0.0.4; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/api/bootstrap/demo-info') {
        if (!enableDemoBootstrap) {
          return sendJson(res, 404, { error: 'DEMO_DISABLED' });
        }
        return sendJson(res, 200, {
          org: state.org,
          bootstrapKeys: state.bootstrapKeys,
          bootstrapPortalDemo: state.bootstrapPortalDemo
        });
      }

      // Public Supply-Chain Trust Summary
      const publicTrustMatch = pathname.match(/^\/api\/public\/trust\/([^/]+)$/);
      if (method === 'GET' && publicTrustMatch) {
        const slug = decodeURIComponent(publicTrustMatch[1]);
        if (slug !== state.org.slug) {
          return sendJson(res, 404, { error: 'ORG_NOT_FOUND' });
        }
        const posture = computeCompliancePosture(state);
        return sendJson(res, 200, {
          orgName: state.org.name,
          orgSlug: state.org.slug,
          securityEmail: state.org.securityEmail,
          overallScore: posture.overallScore,
          grade: posture.grade,
          frameworks: posture.frameworks,
          avgNtiaScore: posture.kpis.avgNtiaScore,
          attestedProducts: posture.kpis.attestedProducts,
          totalProducts: posture.kpis.totalProducts,
          sealedVexCount: posture.kpis.sealedVexCount,
          jwksUrl: '/.well-known/sbomforge-keys.json',
          updatedAt: posture.computedAt
        }, { 'Access-Control-Allow-Origin': '*' });
      }

      // 1-Line Shadow-DOM Embeddable Supply-Chain Trust Widget
      const widgetMatch = pathname.match(/^\/widget\/([^/]+)\.js$/);
      if (method === 'GET' && widgetMatch) {
        const slug = decodeURIComponent(widgetMatch[1]);
        const widgetPath = path.join(PUBLIC_DIR, 'widget.js');
        const template = fs.readFileSync(widgetPath, 'utf8');
        const rendered = template.replace(/__SBOMFORGE_ORG_SLUG__/g, slug.replace(/[^a-zA-Z0-9_-]/g, ''));
        return sendText(res, 200, rendered, 'application/javascript; charset=utf-8', {
          'Access-Control-Allow-Origin': '*'
        });
      }

      // --- Zero-Leakage Buyer Portal Routes ---
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const grant = authenticatePortalRequest(body);
        const view = buildBuyerPortalView(state, grant);
        appendAudit(state, 'portal.accessed', `buyer:${grant.buyerOrg}`, 'portal_grant', grant.id, {
          productIds: grant.productIds
        });
        persist();
        return sendJson(res, 200, view);
      }

      const portalExportMatch = pathname.match(/^\/api\/portal\/export\/([^/]+)\/([^/]+)$/);
      if (method === 'POST' && portalExportMatch) {
        const productId = decodeURIComponent(portalExportMatch[1]);
        const format = decodeURIComponent(portalExportMatch[2]).toLowerCase();
        const body = await readJsonBody(req);
        const grant = authenticatePortalRequest(body);
        if (!grant.productIds.includes(productId)) {
          return sendJson(res, 403, { error: 'SCOPE_FORBIDDEN', message: 'Product not included in buyer portal grant' });
        }
        const product = state.products.find((p) => p.id === productId);
        const latest = getLatestSbomForProduct(state, productId);
        if (!product || !latest) {
          return sendJson(res, 404, { error: 'SBOM_NOT_FOUND' });
        }
        if (format === 'cyclonedx') {
          return sendJson(res, 200, exportCycloneDxJson(latest, product, state.org), {
            'Content-Disposition': `attachment; filename="${product.slug}-${latest.releaseVersion}.cdx.json"`
          });
        }
        if (format === 'spdx') {
          return sendJson(res, 200, exportSpdxJson(latest, product, state.org), {
            'Content-Disposition': `attachment; filename="${product.slug}-${latest.releaseVersion}.spdx.json"`
          });
        }
        if (format === 'openvex') {
          const sealed = state.vexStatements.filter((v) => v.productId === productId && v.sealed);
          return sendJson(res, 200, exportOpenVexJson(sealed, state.org, product), {
            'Content-Disposition': `attachment; filename="${product.slug}-${latest.releaseVersion}.openvex.json"`
          });
        }
        if (format === 'notice') {
          return sendText(res, 200, generateNoticeTxt(state, latest.id), 'text/plain; charset=utf-8', {
            'Content-Disposition': `attachment; filename="${product.slug}-${latest.releaseVersion}-NOTICE.txt"`
          });
        }
        return sendJson(res, 400, { error: 'UNSUPPORTED_FORMAT' });
      }

      // --- Authenticated API Routes ---
      const auth = authenticate(req, urlObj);
      if (pathname.startsWith('/api/')) {
        requireRole(auth, null);
      }

      if (method === 'GET' && pathname === '/api/stream') {
        return sseHub.subscribe(res);
      }

      if (method === 'GET' && pathname === '/api/overview') {
        const posture = computeCompliancePosture(state);
        return sendJson(res, 200, {
          org: state.org,
          actor: auth,
          posture,
          activeSigningKid: state.crypto.activeSigningKid,
          signingKeyCount: state.crypto.signingKeys.length,
          activeVaultKid: state.crypto.activeVaultKid,
          vaultKeyCount: state.crypto.vaultKeys.length,
          evidenceCount: state.evidenceVault.length,
          activePortalGrants: state.portalGrants.filter((g) => !g.revoked).length,
          webhookCount: state.webhooks.length,
          lastPostureCertificate: state.lastPostureCertificate
        });
      }

      // Products
      if (method === 'GET' && pathname === '/api/products') {
        const enriched = state.products.map((p) => {
          const latest = getLatestSbomForProduct(state, p.id);
          const gate = latest ? evaluateReleaseGate(latest, p, state) : null;
          return {
            ...p,
            latestSbomId: latest ? latest.id : null,
            latestReleaseVersion: latest ? latest.releaseVersion : null,
            latestNtiaScore: latest ? latest.ntia.score : null,
            latestAttested: Boolean(latest && latest.attestation),
            gateStatus: gate ? gate.status : 'NO_SBOM'
          };
        });
        return sendJson(res, 200, { products: enriched });
      }

      if (method === 'POST' && pathname === '/api/products') {
        requireRole(auth, ['admin', 'appsec', 'developer']);
        const body = await readJsonBody(req);
        const product = createProduct(state, body, auth.actor);
        persist();
        sseHub.broadcast('product.created', { productId: product.id, name: product.name });
        return sendJson(res, 201, { product });
      }

      const gateMatch = pathname.match(/^\/api\/products\/([^/]+)\/release-gate$/);
      if (method === 'GET' && gateMatch) {
        const pid = decodeURIComponent(gateMatch[1]);
        const product = state.products.find((p) => p.id === pid || p.slug === pid);
        if (!product) return sendJson(res, 404, { error: 'PRODUCT_NOT_FOUND' });
        const sbomId = urlObj.searchParams.get('sbomId');
        const sbom = sbomId
          ? state.sboms.find((s) => s.id === sbomId && s.productId === product.id)
          : getLatestSbomForProduct(state, product.id);
        if (!sbom) {
          return sendJson(res, 404, { error: 'SBOM_NOT_FOUND', message: 'No SBOM found for this product' });
        }
        const gate = evaluateReleaseGate(sbom, product, state);
        return sendJson(res, 200, gate);
      }

      // SBOMs
      if (method === 'GET' && pathname === '/api/sboms') {
        const productIdFilter = urlObj.searchParams.get('productId');
        const list = state.sboms
          .filter((s) => !productIdFilter || s.productId === productIdFilter)
          .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
          .map((s) => {
            const product = state.products.find((p) => p.id === s.productId);
            const lic = product ? evaluateSbomLicenses(s, product, state.licensePolicy, state.licenseWaivers) : null;
            const vuln = evaluateVulnerabilityForSbom(s, state.vulnerabilities, state.vexStatements);
            return {
              id: s.id,
              productId: s.productId,
              productName: product ? product.name : s.productId,
              releaseVersion: s.releaseVersion,
              gitCommitSha: s.gitCommitSha,
              sourceFormat: s.sourceFormat,
              specVersion: s.specVersion,
              canonicalDigest: s.canonicalDigest,
              componentCount: s.components.length,
              ntia: s.ntia,
              uploadedBy: s.uploadedBy,
              attestation: s.attestation,
              rawVaultEvidenceId: s.rawVaultEvidenceId,
              licenseDeniedCount: lic ? lic.deniedCount : 0,
              licenseWarnCount: lic ? lic.warnCount : 0,
              unresolvedKevCount: vuln.unresolvedKevCount,
              unresolvedCriticalCount: vuln.unresolvedCriticalCount,
              createdAt: s.createdAt
            };
          });
        return sendJson(res, 200, { sboms: list });
      }

      if (method === 'GET' && pathname === '/api/sboms/diff') {
        const fromId = urlObj.searchParams.get('from');
        const toId = urlObj.searchParams.get('to');
        if (!fromId || !toId) {
          return sendJson(res, 400, { error: 'VALIDATION_ERROR', message: 'Both "from" and "to" SBOM IDs are required' });
        }
        const diff = compareSbomReleases(state, fromId, toId);
        return sendJson(res, 200, diff);
      }

      if (method === 'POST' && pathname === '/api/sboms/ingest') {
        requireRole(auth, ['admin', 'appsec', 'developer']);
        const body = await readJsonBody(req);
        const actorName = body.uploadedBy ? String(body.uploadedBy) : auth.actor;
        const result = ingestSbom(state, body, actorName);
        persist();
        sseHub.broadcast('sbom.ingested', {
          sbomId: result.sbom.id,
          productId: result.sbom.productId,
          releaseVersion: result.sbom.releaseVersion,
          gateStatus: result.gate.status
        });
        await webhookEngine.dispatch(state, 'sbom.ingested', {
          sbomId: result.sbom.id,
          productId: result.sbom.productId,
          releaseVersion: result.sbom.releaseVersion,
          ntiaScore: result.sbom.ntia.score,
          gateStatus: result.gate.status
        });
        persist();
        return sendJson(res, 201, result);
      }

      const sbomDetailMatch = pathname.match(/^\/api\/sboms\/([^/]+)$/);
      if (method === 'GET' && sbomDetailMatch) {
        const id = decodeURIComponent(sbomDetailMatch[1]);
        const sbom = state.sboms.find((s) => s.id === id);
        if (!sbom) return sendJson(res, 404, { error: 'SBOM_NOT_FOUND' });
        const product = state.products.find((p) => p.id === sbom.productId);
        const licenseEval = evaluateSbomLicenses(sbom, product, state.licensePolicy, state.licenseWaivers);
        const vulnEval = evaluateVulnerabilityForSbom(sbom, state.vulnerabilities, state.vexStatements);
        const gate = evaluateReleaseGate(sbom, product, state);
        return sendJson(res, 200, { sbom, product, licenseEval, vulnEval, gate });
      }

      const sbomAttestMatch = pathname.match(/^\/api\/sboms\/([^/]+)\/attest$/);
      if (method === 'POST' && sbomAttestMatch) {
        requireRole(auth, ['admin', 'appsec']);
        const id = decodeURIComponent(sbomAttestMatch[1]);
        const body = await readJsonBody(req);
        const attestation = attestSbom(state, id, body, auth.actor, auth.role);
        persist();
        sseHub.broadcast('sbom.attested', { sbomId: id, fingerprint: attestation.fingerprint });
        await webhookEngine.dispatch(state, 'sbom.attested', { sbomId: id, attestation });
        persist();
        return sendJson(res, 200, { sbomId: id, attestation });
      }

      const sbomExportMatch = pathname.match(/^\/api\/sboms\/([^/]+)\/export\/([^/]+)$/);
      if (method === 'GET' && sbomExportMatch) {
        const id = decodeURIComponent(sbomExportMatch[1]);
        const format = decodeURIComponent(sbomExportMatch[2]).toLowerCase();
        const sbom = state.sboms.find((s) => s.id === id);
        if (!sbom) return sendJson(res, 404, { error: 'SBOM_NOT_FOUND' });
        const product = state.products.find((p) => p.id === sbom.productId);
        if (format === 'cyclonedx') {
          return sendJson(res, 200, exportCycloneDxJson(sbom, product, state.org), {
            'Content-Disposition': `attachment; filename="${product.slug}-${sbom.releaseVersion}.cdx.json"`
          });
        }
        if (format === 'spdx') {
          return sendJson(res, 200, exportSpdxJson(sbom, product, state.org), {
            'Content-Disposition': `attachment; filename="${product.slug}-${sbom.releaseVersion}.spdx.json"`
          });
        }
        if (format === 'notice') {
          return sendText(res, 200, generateNoticeTxt(state, sbom.id), 'text/plain; charset=utf-8', {
            'Content-Disposition': `attachment; filename="${product.slug}-${sbom.releaseVersion}-NOTICE.txt"`
          });
        }
        if (format === 'csv') {
          return sendBuffer(res, 200, exportComponentsCsvBuffer(state, sbom.id), 'text/csv; charset=utf-8', {
            'Content-Disposition': `attachment; filename="${product.slug}-${sbom.releaseVersion}-components.csv"`
          });
        }
        return sendJson(res, 400, { error: 'UNSUPPORTED_FORMAT' });
      }

      // License Policy & Waivers
      if (method === 'GET' && pathname === '/api/license-policy') {
        return sendJson(res, 200, { policy: state.licensePolicy });
      }
      if (method === 'PUT' && pathname === '/api/license-policy') {
        requireRole(auth, ['admin', 'legal']);
        const body = await readJsonBody(req);
        const policy = updateLicensePolicy(state, body, auth.actor);
        persist();
        sseHub.broadcast('license_policy.updated', { updatedAt: policy.updatedAt });
        return sendJson(res, 200, { policy });
      }

      if (method === 'GET' && pathname === '/api/license-waivers') {
        return sendJson(res, 200, { waivers: state.licenseWaivers });
      }
      if (method === 'POST' && pathname === '/api/license-waivers') {
        requireRole(auth, ['admin', 'appsec', 'legal', 'developer']);
        const body = await readJsonBody(req);
        const waiver = requestLicenseWaiver(state, body, auth.actor);
        persist();
        sseHub.broadcast('license_waiver.requested', { waiverId: waiver.id, licenseId: waiver.licenseId });
        return sendJson(res, 201, { waiver });
      }
      const waiverDecideMatch = pathname.match(/^\/api\/license-waivers\/([^/]+)\/decision$/);
      if (method === 'POST' && waiverDecideMatch) {
        requireRole(auth, ['admin', 'legal']);
        const id = decodeURIComponent(waiverDecideMatch[1]);
        const body = await readJsonBody(req);
        const waiver = decideLicenseWaiver(state, id, body, auth.actor, auth.role);
        persist();
        sseHub.broadcast('license_waiver.decided', { waiverId: waiver.id, status: waiver.status });
        await webhookEngine.dispatch(state, 'license_waiver.decided', {
          waiverId: waiver.id,
          status: waiver.status,
          licenseId: waiver.licenseId,
          expiresAt: waiver.expiresAt
        });
        persist();
        return sendJson(res, 200, { waiver });
      }

      // Vulnerabilities & VEX
      if (method === 'GET' && pathname === '/api/vulnerabilities') {
        const productIdFilter = urlObj.searchParams.get('productId');
        const list = state.vulnerabilities
          .filter((v) => !productIdFilter || v.productId === productIdFilter)
          .map((v) => {
            const latest = getLatestSbomForProduct(state, v.productId);
            const evaluated = latest
              ? evaluateVulnerabilityForSbom(latest, [v], state.vexStatements).items[0]
              : null;
            return {
              ...v,
              effectiveStatus: evaluated ? evaluated.effectiveStatus : v.status,
              vexSealed: evaluated ? evaluated.vexSealed : false,
              vexId: evaluated ? evaluated.vexId : null,
              craEarlyWarningDueAt: evaluated ? evaluated.craEarlyWarningDueAt : null,
              craHoursRemaining: evaluated ? evaluated.craHoursRemaining : null,
              craSlaBreached: evaluated ? evaluated.craSlaBreached : false
            };
          });
        return sendJson(res, 200, { vulnerabilities: list });
      }
      if (method === 'POST' && pathname === '/api/vulnerabilities') {
        requireRole(auth, ['admin', 'appsec', 'developer']);
        const body = await readJsonBody(req);
        const vulnerability = ingestVulnerability(state, body, auth.actor);
        persist();
        sseHub.broadcast('vulnerability.ingested', { vulnId: vulnerability.id, cveId: vulnerability.cveId, cisaKev: vulnerability.cisaKev });
        return sendJson(res, 201, { vulnerability });
      }
      const enisaMatch = pathname.match(/^\/api\/vulnerabilities\/([^/]+)\/enisa-notify$/);
      if (method === 'POST' && enisaMatch) {
        requireRole(auth, ['admin', 'appsec', 'legal']);
        const id = decodeURIComponent(enisaMatch[1]);
        const body = await readJsonBody(req);
        const vulnerability = recordEnisaEarlyWarning(state, id, body, auth.actor);
        persist();
        sseHub.broadcast('eu_cra.enisa_notified', { vulnId: vulnerability.id, cveId: vulnerability.cveId });
        return sendJson(res, 200, { vulnerability });
      }

      if (method === 'GET' && pathname === '/api/vex') {
        return sendJson(res, 200, { vexStatements: state.vexStatements });
      }
      if (method === 'GET' && pathname === '/api/vex/openvex.json') {
        const pid = urlObj.searchParams.get('productId');
        const product = pid ? state.products.find((p) => p.id === pid) : null;
        const filtered = state.vexStatements.filter((v) => (!pid || v.productId === pid) && (urlObj.searchParams.get('includeUnsealed') === 'true' || v.sealed));
        return sendJson(res, 200, exportOpenVexJson(filtered, state.org, product));
      }
      if (method === 'POST' && pathname === '/api/vex') {
        requireRole(auth, ['admin', 'appsec', 'developer']);
        const body = await readJsonBody(req);
        const vex = createVexStatement(state, body, auth.actor);
        persist();
        sseHub.broadcast('vex.created', { vexId: vex.id, cveId: vex.cveId, status: vex.status });
        return sendJson(res, 201, { vex });
      }
      const vexSealMatch = pathname.match(/^\/api\/vex\/([^/]+)\/seal$/);
      if (method === 'POST' && vexSealMatch) {
        requireRole(auth, ['admin', 'appsec']);
        const id = decodeURIComponent(vexSealMatch[1]);
        const body = await readJsonBody(req);
        const vex = sealVexStatement(state, id, body, auth.actor, auth.role);
        persist();
        sseHub.broadcast('vex.sealed', { vexId: vex.id, cveId: vex.cveId, fingerprint: vex.certificateFingerprint });
        await webhookEngine.dispatch(state, 'vex.sealed', {
          vexId: vex.id,
          cveId: vex.cveId,
          status: vex.status,
          fingerprint: vex.certificateFingerprint
        });
        persist();
        return sendJson(res, 200, { vex });
      }

      // AES-256-GCM AAD Evidence Vault & Crypto Operations
      if (method === 'GET' && pathname === '/api/evidence') {
        const items = state.evidenceVault.map((e) => ({
          id: e.id,
          entityType: e.entityType,
          entityId: e.entityId,
          title: e.title,
          category: e.category,
          contentType: e.contentType,
          sizeBytes: e.sizeBytes,
          contentSha256: e.contentSha256,
          kid: e.envelope.kid,
          alg: e.envelope.alg,
          aadHash: e.envelope.aadHash,
          uploadedBy: e.uploadedBy,
          createdAt: e.createdAt
        }));
        return sendJson(res, 200, { evidence: items, activeVaultKid: state.crypto.activeVaultKid });
      }
      if (method === 'POST' && pathname === '/api/evidence') {
        requireRole(auth, ['admin', 'appsec', 'legal', 'developer']);
        const body = await readJsonBody(req);
        const rec = storeEvidenceBlob(state, body, auth.actor);
        persist();
        return sendJson(res, 201, {
          evidence: {
            id: rec.id,
            title: rec.title,
            category: rec.category,
            kid: rec.envelope.kid,
            contentSha256: rec.contentSha256,
            createdAt: rec.createdAt
          }
        });
      }
      const evDecryptMatch = pathname.match(/^\/api\/evidence\/([^/]+)\/decrypt$/);
      if (method === 'GET' && evDecryptMatch) {
        requireRole(auth, ['admin', 'appsec', 'legal', 'auditor']);
        const id = decodeURIComponent(evDecryptMatch[1]);
        const decrypted = decryptEvidenceBlob(state, id, auth.actor);
        persist();
        return sendJson(res, 200, decrypted);
      }

      if (method === 'POST' && pathname === '/api/crypto/rotate-vault-key') {
        requireRole(auth, ['admin']);
        const result = rotateVaultKey(state, auth.actor);
        persist();
        sseHub.broadcast('crypto.vault_key_rotated', result);
        return sendJson(res, 200, result);
      }
      if (method === 'POST' && pathname === '/api/crypto/rotate-signing-key') {
        requireRole(auth, ['admin']);
        const result = rotateSigningKey(state, auth.actor);
        persist();
        sseHub.broadcast('crypto.signing_key_rotated', result);
        return sendJson(res, 200, result);
      }
      if (method === 'POST' && pathname === '/api/crypto/verify-certificate') {
        const body = await readJsonBody(req);
        const check = verifyEd25519Certificate(body.certificate, getPublicJwks(), body.expectedTyp || null);
        return sendJson(res, 200, check);
      }

      // Buyer Portal Grants
      if (method === 'GET' && pathname === '/api/portal-grants') {
        const grants = state.portalGrants.map((g) => ({
          id: g.id,
          jti: g.jti,
          buyerOrg: g.buyerOrg,
          buyerEmail: g.buyerEmail,
          productIds: g.productIds,
          revoked: g.revoked,
          revokedAt: g.revokedAt,
          expiresAt: g.expiresAt,
          createdBy: g.createdBy,
          createdAt: g.createdAt
        }));
        return sendJson(res, 200, { grants });
      }
      if (method === 'POST' && pathname === '/api/portal-grants') {
        requireRole(auth, ['admin', 'appsec', 'legal']);
        const body = await readJsonBody(req);
        const created = createBuyerPortalGrant(state, body, auth.actor);
        persist();
        sseHub.broadcast('portal_grant.created', { grantId: created.grant.id, buyerOrg: created.grant.buyerOrg });
        return sendJson(res, 201, created);
      }
      const grantRevokeMatch = pathname.match(/^\/api\/portal-grants\/([^/]+)\/revoke$/);
      if (method === 'POST' && grantRevokeMatch) {
        requireRole(auth, ['admin', 'appsec', 'legal']);
        const id = decodeURIComponent(grantRevokeMatch[1]);
        const grant = revokeBuyerPortalGrant(state, id, auth.actor);
        persist();
        return sendJson(res, 200, { id: grant.id, revoked: grant.revoked, revokedAt: grant.revokedAt });
      }

      // Compliance Posture, Certification & Sweep
      if (method === 'GET' && pathname === '/api/compliance/posture') {
        return sendJson(res, 200, computeCompliancePosture(state));
      }
      if (method === 'POST' && pathname === '/api/compliance/certify') {
        requireRole(auth, ['admin', 'appsec', 'legal']);
        const cert = issuePostureCertificate(state, auth.actor);
        persist();
        return sendJson(res, 200, { certificate: cert });
      }
      if (method === 'POST' && pathname === '/api/compliance/sweep') {
        requireRole(auth, ['admin', 'appsec']);
        const body = await readJsonBody(req);
        const result = await runGovernanceSweep(state, webhookEngine, auth.actor, { force: Boolean(body.force) });
        persist();
        sseHub.broadcast('governance.sweep', { alertsFired: result.alertsFired });
        return sendJson(res, 200, result);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        return sendJson(res, 200, {
          webhooks: state.webhooks.map((w) => ({
            id: w.id,
            name: w.name,
            url: w.url,
            events: w.events,
            active: w.active,
            lastDeliveryAt: w.lastDeliveryAt,
            lastStatus: w.lastStatus,
            hasSecondarySecret: Boolean(w.secondarySecret && (!w.secondaryExpiresAt || Date.parse(w.secondaryExpiresAt) > Date.now())),
            createdAt: w.createdAt
          })),
          deliveries: state.webhookDeliveries.slice(0, 50)
        });
      }
      if (method === 'POST' && pathname === '/api/webhooks') {
        requireRole(auth, ['admin', 'appsec']);
        const body = await readJsonBody(req);
        let safeUrl;
        try {
          safeUrl = assertSafeWebhookUrl(body.url, { allowLoopback: allowLoopbackWebhooks });
        } catch (err) {
          return sendJson(res, 400, { error: 'SSRF_BLOCKED', message: err.message });
        }
        const secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
        const webhook = {
          id: randomId('whk'),
          name: String(body.name || 'Supply-Chain Webhook').trim(),
          url: safeUrl,
          events: Array.isArray(body.events) && body.events.length > 0 ? body.events.map(String) : ['*'],
          secret,
          secondarySecret: null,
          secondaryExpiresAt: null,
          active: body.active !== false,
          lastDeliveryAt: null,
          lastStatus: null,
          createdAt: new Date().toISOString()
        };
        state.webhooks.push(webhook);
        appendAudit(state, 'webhook.created', auth.actor, 'webhook', webhook.id, { url: webhook.url, events: webhook.events });
        persist();
        return sendJson(res, 201, { webhook, secret });
      }
      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        requireRole(auth, ['admin', 'appsec']);
        const id = decodeURIComponent(whRotateMatch[1]);
        const wh = state.webhooks.find((w) => w.id === id);
        if (!wh) return sendJson(res, 404, { error: 'WEBHOOK_NOT_FOUND' });
        const newSecret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
        wh.secondarySecret = wh.secret;
        wh.secondaryExpiresAt = new Date(Date.now() + 24 * 3600 * 1000).toISOString();
        wh.secret = newSecret;
        appendAudit(state, 'webhook.secret_rotated', auth.actor, 'webhook', wh.id, { graceUntil: wh.secondaryExpiresAt });
        persist();
        return sendJson(res, 200, { id: wh.id, secret: newSecret, secondaryGraceUntil: wh.secondaryExpiresAt });
      }
      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requireRole(auth, ['admin', 'appsec']);
        const did = decodeURIComponent(whReplayMatch[1]);
        const prev = state.webhookDeliveries.find((d) => d.id === did);
        if (!prev) return sendJson(res, 404, { error: 'DELIVERY_NOT_FOUND' });
        const wh = state.webhooks.find((w) => w.id === prev.webhookId);
        if (!wh) return sendJson(res, 404, { error: 'WEBHOOK_NOT_FOUND' });
        const replayed = await webhookEngine.deliverOne(wh, prev.event, prev.payload);
        state.webhookDeliveries.unshift(replayed);
        persist();
        return sendJson(res, 200, { delivery: replayed });
      }

      // Exports & Audit
      if (method === 'GET' && pathname === '/api/exports/components.csv') {
        const sbomId = urlObj.searchParams.get('sbomId') || null;
        return sendBuffer(res, 200, exportComponentsCsvBuffer(state, sbomId), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="sbomforge-components.csv"'
        });
      }
      if (method === 'GET' && pathname === '/api/exports/vex.csv') {
        return sendBuffer(res, 200, exportVexLedgerCsvBuffer(state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="sbomforge-vex-ledger.csv"'
        });
      }
      if (method === 'GET' && pathname === '/api/exports/dossier.html') {
        return sendText(res, 200, exportComplianceDossierHtml(state), 'text/html; charset=utf-8', {
          'Content-Disposition': 'inline; filename="sbomforge-eu-cra-dossier.html"'
        });
      }
      if (method === 'GET' && pathname === '/api/exports/forensic.json') {
        return sendJson(res, 200, exportForensicBundle(state), {
          'Content-Disposition': 'attachment; filename="sbomforge-forensic-bundle.json"'
        });
      }

      if (method === 'GET' && pathname === '/api/audit') {
        const limit = Math.min(500, Math.max(1, Number(urlObj.searchParams.get('limit')) || 100));
        return sendJson(res, 200, {
          total: state.auditLog.length,
          entries: state.auditLog.slice(-limit).reverse()
        });
      }
      if (method === 'GET' && pathname === '/api/audit/verify') {
        return sendJson(res, 200, verifyAuditChain(state.auditLog));
      }

      // API Key Management
      if (method === 'GET' && pathname === '/api/api-keys') {
        requireRole(auth, ['admin']);
        return sendJson(res, 200, {
          apiKeys: state.apiKeys.map((k) => ({
            id: k.id,
            label: k.label,
            role: k.role,
            prefix: k.prefix,
            active: k.active,
            createdAt: k.createdAt
          }))
        });
      }
      if (method === 'POST' && pathname === '/api/api-keys') {
        requireRole(auth, ['admin']);
        const body = await readJsonBody(req);
        const role = ['admin', 'appsec', 'legal', 'developer', 'auditor', 'observer'].includes(body.role) ? body.role : 'observer';
        const generated = generateApiKey(role);
        const rec = {
          id: randomId('key'),
          label: String(body.label || `${role}-key`).trim(),
          role,
          prefix: generated.prefix,
          hash: generated.hash,
          active: true,
          createdAt: new Date().toISOString()
        };
        state.apiKeys.push(rec);
        appendAudit(state, 'api_key.created', auth.actor, 'api_key', rec.id, { role, label: rec.label });
        persist();
        return sendJson(res, 201, { id: rec.id, role, label: rec.label, prefix: rec.prefix, rawKey: generated.raw });
      }

      return sendJson(res, 404, { error: 'NOT_FOUND', message: `Route ${method} ${pathname} not found` });
    } catch (err) {
      const status = err.statusCode || 500;
      return sendJson(res, status, {
        error: err.code || (status === 500 ? 'INTERNAL_ERROR' : 'REQUEST_ERROR'),
        message: err.message,
        blockers: err.blockers || undefined
      });
    }
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      if (!res.headersSent) {
        sendJson(res, 500, { error: 'INTERNAL_ERROR', message: err.message });
      }
    });
  });

  return {
    server,
    state,
    store,
    sseHub,
    listen(port = Number(process.env.PORT) || 3940, host = '127.0.0.1') {
      return new Promise((resolve) => {
        server.listen(port, host, () => {
          const addr = server.address();
          resolve({ port: addr.port, host: addr.address, url: `http://${addr.address}:${addr.port}` });
        });
      });
    },
    close() {
      sseHub.closeAll();
      return new Promise((resolve) => server.close(() => resolve()));
    }
  };
}

if (require.main === module) {
  const app = createApp({ allowLoopbackWebhooks: process.env.ALLOW_LOOPBACK_WEBHOOKS === 'true' });
  app.listen().then(({ url }) => {
    process.stdout.write(`SBOMForge running at ${url}\n`);
    process.stdout.write(`  Studio UI:  ${url}/\n`);
    process.stdout.write(`  Buyer Portal: ${url}/portal\n`);
    process.stdout.write(`  JWKS:       ${url}/.well-known/sbomforge-keys.json\n`);
    process.stdout.write(`  Metrics:    ${url}/metrics\n`);
  });
}

module.exports = { createApp };
