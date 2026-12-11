'use strict';

const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const {
  ROLE_PERMISSIONS,
  assertNoPrototypePollution,
  sha256Hex,
  randomId,
  hashSecretPin,
  verifySecretPin,
  rotateSigningKey,
  getJwksDocument,
  signCertificate,
  verifyCertificateWithJwks,
  signPortalToken,
  verifyPortalToken,
  verifyActorEsigReauth,
  appendAudit,
  verifyAuditChain,
  authenticateActor,
  hasPermission,
  canAccessBessRegion,
} = require('./security');
const {
  BESS_DOMAINS,
  BESS_REGIONS,
  CHEMISTRY_TIERS,
  MANDATORY_CONTROLS,
  NON_WAIVABLE_CODES,
  validateUl9540aReportId,
  validateInterconnectionId,
  validateAhjPermitId,
  evaluateBessUnitCompliance,
  evaluateCommissioningAuditCompliance,
  evaluateFirmwareOrInterlockCompliance,
  evaluateBessIncidentDeadlines,
  parseNonNegativeBigIntString,
  calculateNfpa855EngineeringProfile,
} = require('./bess-engine');
const { evaluateSiteGate, computePortfolioSummary } = require('./compliance-engine');
const {
  storeVaultDocument,
  sanitizeVaultMeta,
  decryptVaultDocument,
  rotateVaultKek,
  setVaultLegalHold,
  shredVaultDocument,
} = require('./vault-engine');
const {
  createWebhook,
  rotateWebhookSecret,
  updateWebhook,
  deleteWebhook,
  emitWebhookEvent,
  replayDelivery,
} = require('./webhook-engine');
const {
  DOSSIER_STYLE_CSP_HASH,
  exportSitesCsv,
  exportBessUnitsCsv,
  exportFirmwareInterlocksCsv,
  exportIncidentsCsv,
  buildRegulatoryDossierJson,
  exportDossierHtml,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const RADAR_COOLDOWN_MS = 24 * 60 * 60 * 1000;
const PORTAL_MAX_PIN_FAILURES = 5;
const PORTAL_LOCKOUT_MS = 15 * 60 * 1000;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function setSecurityHeaders(res, options = {}) {
  const styleSrc = options.styleHash ? `'self' ${options.styleHash}` : "'self'";
  res.setHeader(
    'Content-Security-Policy',
    `default-src 'self'; script-src 'self'; style-src ${styleSrc}; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
}

function sendJson(res, status, data) {
  setSecurityHeaders(res);
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function sendBuffer(res, status, contentType, buf, extraHeaders = {}, secOptions = {}) {
  setSecurityHeaders(res, secOptions);
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...extraHeaders,
  });
  res.end(buf);
}

function redactWebhookForList(hook) {
  const secretStr = String(hook.secret || '');
  const secretHint = secretStr.length > 10 ? `${secretStr.slice(0, 6)}...${secretStr.slice(-4)}` : 'redacted';
  return {
    id: hook.id,
    name: hook.name,
    url: hook.url,
    events: hook.events,
    secretHint,
    hasPreviousSecret: Boolean(hook.previousSecret),
    previousSecretExpiresAt: hook.previousSecretExpiresAt || null,
    active: hook.active,
    createdAt: hook.createdAt,
    rotatedAt: hook.rotatedAt || null,
  };
}

const PUBLIC_CORS_PATHS = new Set([
  '/api/public/posture',
  '/.well-known/jwks.json',
  '/widget.js',
  '/livez',
  '/readyz',
  '/api/openapi.json',
]);

function applyCorsHeaders(req, res, pathname, configuredOrigins) {
  const origin = req.headers.origin;
  if (PUBLIC_CORS_PATHS.has(pathname)) {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-API-Key, Authorization, X-Request-Id');
    return true;
  }
  if (!configuredOrigins || configuredOrigins.length === 0) return false;
  if (configuredOrigins.includes('*')) {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-API-Key, Authorization, X-Request-Id');
    return true;
  }
  if (origin && configuredOrigins.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-API-Key, Authorization, X-Request-Id');
    return true;
  }
  return false;
}

function buildOpenApiSpec() {
  return {
    openapi: '3.1.0',
    info: {
      title: 'BESSForge API — NFPA 855, UL 9540A & IEEE 1547-2018/1547.3 Compliance Studio',
      version: '1.1.0',
      description:
        'Self-hosted Utility-Scale Battery Energy Storage System (BESS) thermal-runaway BMS, gas-detection/deflagration interlock, and inverter OT cybersecurity compliance studio.',
    },
    components: {
      securitySchemes: {
        ApiKeyAuth: { type: 'apiKey', in: 'header', name: 'X-API-Key' },
        PortalBearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'BSXP1' },
      },
    },
    paths: {
      '/health': { get: { summary: 'Service & Genesis audit chain health' } },
      '/livez': { get: { summary: 'Kubernetes liveness probe' } },
      '/readyz': { get: { summary: 'Kubernetes readiness probe (audit chain & store check)' } },
      '/metrics': { get: { summary: 'Prometheus text metrics exposition' } },
      '/.well-known/jwks.json': { get: { summary: 'Ed25519 JWKS verification keyset' } },
      '/api/public/posture': { get: { summary: 'Public CORS-enabled fleet posture summary for embeddable widget' } },
      '/api/openapi.json': { get: { summary: 'Machine-readable OpenAPI 3.1 specification' } },
      '/api/validators/ul9540a': { get: { summary: 'Validate UL 9540A Thermal Runaway Report ID' } },
      '/api/validators/interconnection': { get: { summary: 'Validate Utility/ISO/EIA-860/ENTSO-E Interconnection ID' } },
      '/api/validators/ahj': { get: { summary: 'Validate NFPA 855 AHJ / IFC 1207 Fire Permit ID' } },
      '/api/calculators/nfpa855': { post: { summary: 'Deterministic NFPA 855 / UL 9540A / IEEE 1547 (50/60 Hz) engineering calculator' } },
      '/api/overview': { get: { summary: 'Fleet portfolio summary, statutory exposure & radar status' } },
      '/api/sites': { get: { summary: 'List BESS sites with gate posture' }, post: { summary: 'Register new utility-scale BESS site' } },
      '/api/sites/{siteId}/certify': { post: { summary: 'Dual-control 2FA e-Sig site certification (BSST1)' } },
      '/api/sites/{siteId}/gate': { get: { summary: 'Evaluate BESS energization gate (200 PASS / 451 BLOCKED / 423 FROZEN)' } },
      '/api/sites/{siteId}/quarantine': { post: { summary: 'Engage per-site Fire-Department emergency disconnect quarantine' } },
      '/api/sites/{siteId}/release-quarantine': { post: { summary: 'Dual-control 2FA e-Sig release from site quarantine (BSQR1)' } },
      '/api/controls': { get: { summary: 'List 12 mandatory NFPA 855 / IEEE 1547 controls' } },
      '/api/controls/{controlId}': { patch: { summary: 'Update mandatory control status & evidence reference' } },
      '/api/bess-units': { get: { summary: 'List BESS container/BMS/inverter blocks' }, post: { summary: 'Register BESS block' } },
      '/api/bess-units/{unitId}/approve': { post: { summary: 'Atomic dual-control BESS block clearance (BSUN1)' } },
      '/api/audits': { get: { summary: 'List annual AHJ Fire / HMA commissioning audits' }, post: { summary: 'Log AHJ commissioning audit' } },
      '/api/audits/{auditId}/approve': { post: { summary: 'Dual-control AHJ audit sign-off (BSAU1)' } },
      '/api/firmware-interlocks': { get: { summary: 'List signed BMS/inverter OTA & thermal interlock tests' }, post: { summary: 'Record OTA or thermal interlock test' } },
      '/api/firmware-interlocks/{recordId}/approve': { post: { summary: 'Dual-control OTA / interlock sign-off (BSFW1)' } },
      '/api/incidents': { get: { summary: 'List thermal runaway / grid cyber incidents' }, post: { summary: 'Report incident and arm 15m/1h/24h regulatory clocks' } },
      '/api/incidents/{incidentId}/close': { post: { summary: 'Dual-control incident closure (BSIN1)' } },
      '/api/vendors': { get: { summary: 'List BESS OEM / EPC vendors' }, post: { summary: 'Register BESS OEM / EPC vendor' } },
      '/api/vendors/{vendorId}/approve': { post: { summary: 'Dual-control vendor approval (BSVN1)' } },
      '/api/waivers': { get: { summary: 'List alternative engineering waivers' }, post: { summary: 'Request time-bounded <=90d waiver (non-waivable controls hard-blocked 403)' } },
      '/api/waivers/{waiverId}/approve': { post: { summary: 'Dual-control waiver sign-off (BSWA1)' } },
      '/api/governance/freeze': { post: { summary: 'Engage global BESS emergency energization freeze (423)' } },
      '/api/governance/unfreeze': { post: { summary: 'Lift global BESS emergency freeze' } },
      '/api/radar/run': { post: { summary: 'Run 24h continuous BESS posture radar (BSPR1)' } },
      '/api/keys/rotate': { post: { summary: 'Rotate Ed25519 JWKS signing key with dual-key grace' } },
      '/api/vault': { get: { summary: 'List 10-year AES-256-GCM AHJ evidence vault records' }, post: { summary: 'Encrypt and store AHJ evidence artifact' } },
      '/api/vault/rotate-kek': { post: { summary: 'Rotate vault KEK and rewrap active DEKs' } },
      '/api/vault/{recordId}/decrypt': { post: { summary: 'Decrypt vault artifact with GCM AAD tamper verification' } },
      '/api/vault/{recordId}/legal-hold': { post: { summary: 'Set or release regulatory legal hold' } },
      '/api/vault/{recordId}/shred': { post: { summary: 'Cryptographically shred artifact (blocked by legal hold or 10-yr retention)' } },
      '/api/portal/invites': { get: { summary: 'List external AHJ/Utility portal invites' }, post: { summary: 'Issue salted-scrypt PIN-gated portal invite' } },
      '/api/portal/invites/{inviteId}/revoke': { post: { summary: 'Revoke portal invite' } },
      '/api/portal/auth': { post: { summary: 'Authenticate external partner and issue BSXP1 token' } },
      '/api/portal/view': { get: { summary: 'Zero-leakage scoped BESS site view for external AHJ/Utility partner' } },
      '/api/portal/vendor-submission': { post: { summary: 'External OEM/EPC compliance submission' } },
      '/api/portal/tokens/revoke-jti': { post: { summary: 'Revoke active BSXP1 session by JTI' } },
      '/api/webhooks': { get: { summary: 'List webhooks (redacted secrets) & recent deliveries' }, post: { summary: 'Register SSRF-guarded HMAC webhook' } },
      '/api/webhooks/{webhookId}': { patch: { summary: 'Update webhook active state, URL, name, or events' }, delete: { summary: 'Delete webhook' } },
      '/api/webhooks/{webhookId}/rotate-secret': { post: { summary: 'Rotate webhook HMAC signing secret with dual-secret grace' } },
      '/api/webhooks/deliveries/{deliveryId}/replay': { post: { summary: 'Replay recorded webhook delivery' } },
      '/api/admin/api-keys': { get: { summary: 'List operator API keys (Admin only, redacted hashes)' }, post: { summary: 'Provision new operator API key (Admin only)' } },
      '/api/admin/api-keys/{keyId}/revoke': { post: { summary: 'Revoke operator API key (Admin only)' } },
      '/api/exports/sites.csv': { get: { summary: 'Export BOM-prefixed formula-safe BESS sites CSV' } },
      '/api/exports/bess-units.csv': { get: { summary: 'Export BOM-prefixed formula-safe BESS units CSV' } },
      '/api/exports/firmware-interlocks.csv': { get: { summary: 'Export BOM-prefixed formula-safe OTA/interlocks CSV' } },
      '/api/exports/incidents.csv': { get: { summary: 'Export BOM-prefixed formula-safe incidents CSV' } },
      '/api/exports/dossier.json': { get: { summary: 'Export structured NFPA 855 / UL 9540A / IEEE 1547 regulatory dossier JSON' } },
      '/api/exports/dossier.html': { get: { summary: 'Export printable A4 HTML regulatory dossier (CSP SHA-256 style hash)' } },
      '/api/audit': { get: { summary: 'List region-scoped SHA-256 audit log entries' } },
      '/api/audit/verify': { get: { summary: 'Verify full Genesis SHA-256 audit chain integrity' } },
      '/api/certificates/verify': { post: { summary: 'Verify Ed25519 certificate token against live JWKS' } },
    },
  };
}

function readJsonBodyRaw(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let tooLarge = false;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        tooLarge = true;
        chunks.length = 0;
        return;
      }
      if (!tooLarge) chunks.push(chunk);
    });
    req.on('end', () => {
      if (tooLarge) {
        const err = new Error(`Payload exceeds maximum allowed size of ${maxBytes} bytes`);
        err.status = 413;
        err.code = 'PAYLOAD_TOO_LARGE';
        return reject(err);
      }
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        const parsed = JSON.parse(raw);
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(err);
        const parseErr = new Error('Invalid JSON payload');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

function createError(status, code, message, extra = {}) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  Object.assign(err, extra);
  return err;
}

function createBessServer(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'bessforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const maxBodyBytes = Number.isFinite(Number(options.maxBodyBytes)) ? Number(options.maxBodyBytes) : 1024 * 1024;
  const corsOrigins = Array.isArray(options.corsOrigins)
    ? options.corsOrigins
    : process.env.BESSFORGE_CORS_ORIGINS
      ? String(process.env.BESSFORGE_CORS_ORIGINS)
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)
      : [];
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();
  const persistEsigState = () => store.save();
  const readJsonBody = (req, limit = maxBodyBytes) => readJsonBodyRaw(req, limit);
  const metrics = {
    requestsTotal: 0,
    errorsTotal: 0,
    gateChecksTotal: 0,
    certificatesIssued: 0,
    startedAt: Date.now(),
  };

  function getApiKeyFromReq(req, urlObj) {
    const h = req.headers['x-api-key'];
    if (h) return String(h);
    const auth = req.headers.authorization;
    if (auth && auth.startsWith('Bearer ')) return auth.slice(7).trim();
    const q = urlObj.searchParams.get('apiKey');
    if (q) return q;
    return null;
  }

  function requireAuth(req, urlObj, permission) {
    const key = getApiKeyFromReq(req, urlObj);
    const actor = authenticateActor(store.getState(), key);
    if (!actor) throw createError(401, 'UNAUTHORIZED', 'Valid BESSForge API key required');
    if (permission && !hasPermission(actor, permission)) {
      throw createError(403, 'FORBIDDEN_ROLE', `Role ${actor.role} lacks permission "${permission}"`);
    }
    return actor;
  }

  function requireRegion(actor, bessRegion) {
    if (!canAccessBessRegion(actor, bessRegion)) {
      throw createError(
        403,
        'REGION_SCOPE_DENIED',
        `Actor regionScope "${actor.regionScope}" cannot access BESS region "${bessRegion}"`
      );
    }
  }

  function findSiteOr404(state, siteId) {
    const site = (state.sites || []).find((s) => s.id === siteId);
    if (!site) throw createError(404, 'SITE_NOT_FOUND', `BESS site "${siteId}" not found`);
    return site;
  }

  function assertDualControl(creatorId, approverActor, label) {
    if (creatorId && approverActor && creatorId === approverActor.id) {
      throw createError(
        409,
        'SOD_VIOLATION',
        `Dual-control Separation of Duties violation: creator "${creatorId}" cannot self-approve ${label}`
      );
    }
  }

  function emitLiveAndWebhook(eventName, payload, regionScope = 'ALL') {
    sseHub.broadcast(eventName, payload, regionScope);
    return emitWebhookEvent(store.getState(), eventName, payload, {
      allowLoopback: allowLoopbackWebhooks,
    }).then((deliveries) => {
      if (deliveries.length > 0) store.save();
      return deliveries;
    });
  }

  function serveStatic(req, res, rawUrl) {
    const rawPathOnly = String(rawUrl || '/').split('?')[0];
    let decoded;
    try {
      decoded = decodeURIComponent(rawPathOnly);
    } catch {
      return sendJson(res, 403, { error: 'FORBIDDEN_PATH', message: 'Malformed URI encoding rejected' });
    }
    if (
      rawPathOnly.includes('..') ||
      decoded.includes('..') ||
      decoded.includes('\\') ||
      decoded.includes('\0')
    ) {
      return sendJson(res, 403, { error: 'FORBIDDEN_PATH', message: 'Path traversal blocked' });
    }

    let rel = decoded;
    if (rel === '/' || rel === '') rel = '/index.html';
    else if (rel === '/portal' || rel === '/portal/') rel = '/portal.html';

    const resolved = path.resolve(PUBLIC_DIR, `.${rel}`);
    const publicRoot = path.resolve(PUBLIC_DIR);
    if (!resolved.startsWith(publicRoot + path.sep) && resolved !== publicRoot) {
      return sendJson(res, 403, { error: 'FORBIDDEN_PATH', message: 'Path outside public root blocked' });
    }
    if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
      return sendJson(res, 404, { error: 'NOT_FOUND', message: `Resource "${rel}" not found` });
    }
    const ext = path.extname(resolved).toLowerCase();
    const mime = MIME_TYPES[ext] || 'application/octet-stream';
    const buf = fs.readFileSync(resolved);
    return sendBuffer(res, 200, mime, buf);
  }

  async function handleRequest(req, res) {
    metrics.requestsTotal += 1;
    const incomingReqId = req.headers['x-request-id'];
    const requestId =
      incomingReqId && /^[A-Za-z0-9._-]{4,64}$/.test(String(incomingReqId))
        ? String(incomingReqId)
        : randomId('req');
    res.setHeader('X-Request-Id', requestId);

    const rawUrl = req.url || '/';
    const rawPathOnly = rawUrl.split('?')[0];
    if (
      rawPathOnly.includes('..') ||
      /%2e%2e/i.test(rawPathOnly) ||
      rawPathOnly.includes('\\') ||
      rawPathOnly.includes('%5c') ||
      rawPathOnly.includes('%5C')
    ) {
      return sendJson(res, 403, { error: 'FORBIDDEN_PATH', message: 'Path traversal blocked' });
    }

    try {
      let urlObj;
      try {
        urlObj = new URL(rawUrl, 'http://127.0.0.1');
      } catch {
        throw createError(400, 'INVALID_URL', 'Malformed request URL');
      }
      const pathname = urlObj.pathname;
      const method = req.method.toUpperCase();

      applyCorsHeaders(req, res, pathname, corsOrigins);
      if (method === 'OPTIONS') {
        setSecurityHeaders(res);
        res.writeHead(204);
        return res.end();
      }

      // Public endpoints
      if (method === 'GET' && pathname === '/livez') {
        return sendJson(res, 200, { status: 'alive', service: 'bessforge' });
      }

      if (method === 'GET' && pathname === '/readyz') {
        const state = store.getState();
        const auditChain = verifyAuditChain(state.auditLog || []);
        const ready = Boolean(state && auditChain.valid);
        return sendJson(res, ready ? 200 : 503, {
          status: ready ? 'ready' : 'not_ready',
          service: 'bessforge',
          auditChainValid: auditChain.valid,
        });
      }

      if (method === 'GET' && pathname === '/api/openapi.json') {
        return sendJson(res, 200, buildOpenApiSpec());
      }

      if (method === 'GET' && pathname === '/health') {
        const state = store.getState();
        return sendJson(res, 200, {
          status: 'ok',
          service: 'bessforge',
          version: state.version || '1.0.0',
          globalFreeze: Boolean(state.governance && state.governance.globalFreeze),
          uptimeSeconds: Math.floor((Date.now() - metrics.startedAt) / 1000),
          auditChain: verifyAuditChain(state.auditLog || []),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwksDocument(store.getState()));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const summary = computePortfolioSummary(store.getState(), 'ALL');
        const postureStatus = summary.globalFreeze
          ? 'FROZEN'
          : summary.totalSites > 0 && summary.passedSites === summary.totalSites
            ? 'COMPLIANT'
            : 'ATTENTION_REQUIRED';
        return sendJson(res, 200, {
          service: 'BESSForge',
          standards: ['NFPA 855', 'UL 9540A', 'IEEE 1547-2018', 'IEEE 1547.3-2023', 'IEC 62933-5-2'],
          status: postureStatus,
          totalSites: summary.totalSites,
          passedSites: summary.passedSites,
          blockedSites: summary.blockedSites,
          totalCapacityMwh: summary.totalCapacityMwh,
          totalBlockers: summary.totalBlockers,
          generatedAt: summary.generatedAt,
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        const summary = computePortfolioSummary(store.getState(), 'ALL');
        const lines = [
          '# HELP bessforge_http_requests_total Total HTTP requests handled',
          '# TYPE bessforge_http_requests_total counter',
          `bessforge_http_requests_total ${metrics.requestsTotal}`,
          '# HELP bessforge_http_errors_total Total HTTP error responses',
          '# TYPE bessforge_http_errors_total counter',
          `bessforge_http_errors_total ${metrics.errorsTotal}`,
          '# HELP bessforge_gate_checks_total Total BESS energization gate checks',
          '# TYPE bessforge_gate_checks_total counter',
          `bessforge_gate_checks_total ${metrics.gateChecksTotal}`,
          '# HELP bessforge_certificates_issued_total Total Ed25519 certificates issued',
          '# TYPE bessforge_certificates_issued_total counter',
          `bessforge_certificates_issued_total ${metrics.certificatesIssued}`,
          '# HELP bessforge_sites_total Total registered BESS sites',
          '# TYPE bessforge_sites_total gauge',
          `bessforge_sites_total ${summary.totalSites}`,
          '# HELP bessforge_sites_passed Total BESS sites passing energization gate',
          '# TYPE bessforge_sites_passed gauge',
          `bessforge_sites_passed ${summary.passedSites}`,
          '# HELP bessforge_open_blockers_total Total open NFPA 855 / IEEE 1547 blockers',
          '# TYPE bessforge_open_blockers_total gauge',
          `bessforge_open_blockers_total ${summary.totalBlockers}`,
          '# HELP bessforge_fleet_capacity_mwh Total monitored BESS energy capacity in MWh',
          '# TYPE bessforge_fleet_capacity_mwh gauge',
          `bessforge_fleet_capacity_mwh ${summary.totalCapacityMwh}`,
        ];
        return sendBuffer(res, 200, 'text/plain; version=0.0.4; charset=utf-8', Buffer.from(`${lines.join('\n')}\n`, 'utf8'));
      }

      // Public Domain Validators
      if (method === 'GET' && pathname === '/api/validators/ul9540a') {
        return sendJson(res, 200, validateUl9540aReportId(urlObj.searchParams.get('id')));
      }
      if (method === 'GET' && pathname === '/api/validators/interconnection') {
        return sendJson(res, 200, validateInterconnectionId(urlObj.searchParams.get('id')));
      }
      if (method === 'GET' && pathname === '/api/validators/ahj') {
        return sendJson(res, 200, validateAhjPermitId(urlObj.searchParams.get('id')));
      }
      if (method === 'POST' && pathname === '/api/calculators/nfpa855') {
        requireAuth(req, urlObj, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, calculateNfpa855EngineeringProfile(body));
      }

      // External Zero-Leakage PIN-Gated Portal Auth & Views
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const state = store.getState();
        const invite = (state.portalInvites || []).find((i) => i.id === body.inviteId);
        if (!invite || invite.status !== 'ACTIVE') {
          throw createError(401, 'PORTAL_AUTH_FAILED', 'Invalid or revoked AHJ / Utility portal invite');
        }
        if (invite.expiresAt && new Date(invite.expiresAt).getTime() < Date.now()) {
          throw createError(401, 'PORTAL_INVITE_EXPIRED', 'Portal invite has expired');
        }
        if (invite.lockedUntil) {
          const lockedUntilMs = new Date(invite.lockedUntil).getTime();
          if (Number.isFinite(lockedUntilMs) && lockedUntilMs > Date.now()) {
            const retryAfterSeconds = Math.max(1, Math.ceil((lockedUntilMs - Date.now()) / 1000));
            throw createError(
              429,
              'PORTAL_PIN_LOCKED',
              `Too many failed portal PIN attempts; invite locked for ${retryAfterSeconds}s`,
              { retryAfterSeconds }
            );
          }
          store.mutate((s) => {
            const target = (s.portalInvites || []).find((i) => i.id === invite.id);
            if (target) {
              target.failedAttempts = 0;
              target.lockedUntil = null;
            }
          });
        }
        if (!verifySecretPin(body.pin, invite.pinHash)) {
          let lockedNow = false;
          let retryAfterSeconds = 0;
          store.mutate((s) => {
            const target = (s.portalInvites || []).find((i) => i.id === invite.id);
            if (!target) return;
            target.failedAttempts = Number(target.failedAttempts || 0) + 1;
            if (target.failedAttempts >= PORTAL_MAX_PIN_FAILURES) {
              target.lockedUntil = new Date(Date.now() + PORTAL_LOCKOUT_MS).toISOString();
              lockedNow = true;
              retryAfterSeconds = Math.ceil(PORTAL_LOCKOUT_MS / 1000);
              appendAudit(s, {
                action: 'PORTAL_AUTH_LOCKED',
                actorId: `portal:${target.id}`,
                actorRole: target.partnerType,
                regionScope: target.bessRegion,
                resourceType: 'portal_invite',
                resourceId: target.id,
                summary: `Locked external portal invite ${target.id} after ${target.failedAttempts} consecutive PIN failures`,
                details: { lockedUntil: target.lockedUntil },
              });
            }
          });
          if (lockedNow) {
            throw createError(
              429,
              'PORTAL_PIN_LOCKED',
              `Too many failed portal PIN attempts; invite locked for ${retryAfterSeconds}s`,
              { retryAfterSeconds }
            );
          }
          throw createError(401, 'PORTAL_AUTH_FAILED', 'Invalid portal access PIN');
        }
        const signed = signPortalToken(
          state,
          {
            inviteId: invite.id,
            siteId: invite.siteId,
            bessRegion: invite.bessRegion,
            partnerName: invite.partnerName,
            partnerType: invite.partnerType,
          },
          3600
        );
        store.mutate((s) => {
          const target = (s.portalInvites || []).find((i) => i.id === invite.id);
          if (target) {
            target.failedAttempts = 0;
            target.lockedUntil = null;
          }
          appendAudit(s, {
            action: 'PORTAL_AUTH_GRANTED',
            actorId: `portal:${invite.id}`,
            actorRole: invite.partnerType,
            regionScope: invite.bessRegion,
            resourceType: 'portal_invite',
            resourceId: invite.id,
            summary: `External ${invite.partnerType} authenticated for BESS site ${invite.siteId}`,
            details: { jti: signed.payload.jti, partnerName: invite.partnerName },
          });
        });
        return sendJson(res, 200, {
          token: signed.token,
          jti: signed.payload.jti,
          expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
          siteId: invite.siteId,
          partnerName: invite.partnerName,
          partnerType: invite.partnerType,
        });
      }

      if (method === 'GET' && pathname === '/api/portal/view') {
        const auth = req.headers.authorization || '';
        const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : urlObj.searchParams.get('token');
        const state = store.getState();
        const check = verifyPortalToken(state, token);
        if (!check.valid) {
          throw createError(401, 'PORTAL_TOKEN_INVALID', `Portal token rejected: ${check.reason}`);
        }
        const siteId = check.payload.siteId;
        const site = findSiteOr404(state, siteId);
        const gate = evaluateSiteGate(state, siteId);
        const units = (state.bessUnits || [])
          .filter((u) => u.siteId === siteId)
          .map((u) => ({
            id: u.id,
            unitTag: u.unitTag,
            name: u.name,
            ul9540aReportId: u.ul9540aReportId,
            offGasDetectorLflPct: u.offGasDetectorLflPct,
            separationDistanceFt: u.separationDistanceFt,
            ieee1547CyberProtocol: u.ieee1547CyberProtocol,
            tlsVersion: u.tlsVersion,
            hardwiredFireDisconnectTested: u.hardwiredFireDisconnectTested,
            status: u.status,
          }));
        const audits = (state.audits || [])
          .filter((a) => a.siteId === siteId)
          .map((a) => ({
            id: a.id,
            title: a.title,
            assessor: a.assessor,
            hmaApprovedByAhj: a.hmaApprovedByAhj,
            emergencyDisconnectLiveTripPassed: a.emergencyDisconnectLiveTripPassed,
            status: a.status,
          }));
        // Zero-leakage: only expose the scoped site, never internal apiKeys, vault ciphertexts, or other sites
        return sendJson(res, 200, {
          portalSession: {
            inviteId: check.payload.inviteId,
            jti: check.payload.jti,
            partnerName: check.payload.partnerName,
            partnerType: check.payload.partnerType,
          },
          site: {
            id: site.id,
            name: site.name,
            interconnectionId: site.interconnectionId,
            ahjPermitId: site.ahjPermitId,
            ul9540aReportId: site.ul9540aReportId,
            bessRegion: site.bessRegion,
            bessDomain: site.bessDomain,
            chemistryTier: site.chemistryTier,
            powerMw: site.powerMw,
            capacityMwh: site.capacityMwh,
            status: site.status,
            certificateToken: site.certificate ? site.certificate.token : null,
          },
          gate,
          bessUnits: units,
          audits,
          jwks: getJwksDocument(state),
        });
      }

      if (method === 'POST' && pathname === '/api/portal/vendor-submission') {
        const auth = req.headers.authorization || '';
        const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
        const state = store.getState();
        const check = verifyPortalToken(state, token);
        if (!check.valid) {
          throw createError(401, 'PORTAL_TOKEN_INVALID', `Portal token rejected: ${check.reason}`);
        }
        const body = await readJsonBody(req);
        if (!body.name) throw createError(400, 'VALIDATION_ERROR', 'Vendor/OEM name is required');
        const site = findSiteOr404(state, check.payload.siteId);
        const vendor = store.mutate((s) => {
          const rec = {
            id: randomId('ven'),
            siteId: site.id,
            bessRegion: site.bessRegion,
            name: String(body.name).trim(),
            category: String(body.category || 'BESS_INVERTER_BMS_OEM').toUpperCase(),
            ul9540aCertified: Boolean(body.ul9540aCertified),
            iec62443Certified: Boolean(body.iec62443Certified),
            sbomSubmitted: Boolean(body.sbomSubmitted),
            status: 'PENDING_APPROVAL',
            submittedViaPortal: true,
            createdBy: `portal:${check.payload.inviteId}`,
            approvedBy: null,
            approvedAt: null,
            certificate: null,
            createdAt: new Date().toISOString(),
          };
          s.vendors.push(rec);
          appendAudit(s, {
            action: 'PORTAL_VENDOR_SUBMITTED',
            actorId: `portal:${check.payload.inviteId}`,
            actorRole: check.payload.partnerType,
            regionScope: site.bessRegion,
            resourceType: 'vendor',
            resourceId: rec.id,
            summary: `External portal partner submitted BESS OEM/EPC "${rec.name}" for dual-control review`,
            details: { siteId: site.id },
          });
          return rec;
        });
        await emitLiveAndWebhook('bess.vendor.submitted', { siteId: site.id, vendorId: vendor.id }, site.bessRegion);
        return sendJson(res, 201, { vendor, gate: evaluateSiteGate(store.getState(), site.id) });
      }

      // Authenticated API Endpoints
      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, urlObj, 'overview:read');
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-store',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, actor);
        return;
      }

      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, urlObj, 'overview:read');
        const state = store.getState();
        const summary = computePortfolioSummary(state, actor.regionScope);
        return sendJson(res, 200, {
          actor: { id: actor.id, name: actor.name, role: actor.role, regionScope: actor.regionScope },
          summary,
          domains: BESS_DOMAINS,
          regions: BESS_REGIONS,
          chemistryTiers: CHEMISTRY_TIERS,
          radar: {
            lastRunAt: state.radar.lastRunAt,
            historyCount: (state.radar.history || []).length,
            lastCertToken: state.radar.lastCert ? state.radar.lastCert.token : null,
          },
          auditChain: verifyAuditChain(state.auditLog || []),
        });
      }

      // Sites
      if (method === 'GET' && pathname === '/api/sites') {
        const actor = requireAuth(req, urlObj, 'sites:read');
        const state = store.getState();
        const sites = (state.sites || [])
          .filter((s) => canAccessBessRegion(actor, s.bessRegion))
          .map((s) => ({ ...s, gate: evaluateSiteGate(state, s.id) }));
        return sendJson(res, 200, { sites });
      }

      if (method === 'POST' && pathname === '/api/sites') {
        const actor = requireAuth(req, urlObj, 'sites:write');
        const body = await readJsonBody(req);
        const name = String(body.name || '').trim();
        if (!name) throw createError(400, 'VALIDATION_ERROR', 'BESS site name is required');
        const bessRegion = String(body.bessRegion || 'US_NFPA855_IEEE1547').toUpperCase();
        if (!BESS_REGIONS.includes(bessRegion)) {
          throw createError(400, 'INVALID_REGION', `Unsupported BESS region "${bessRegion}"`);
        }
        requireRegion(actor, bessRegion);
        const bessDomain = String(body.bessDomain || 'UTILITY_SCALE_GRID_BESS').toUpperCase();
        if (!BESS_DOMAINS.includes(bessDomain)) {
          throw createError(400, 'INVALID_DOMAIN', `Unsupported BESS domain "${bessDomain}"`);
        }
        const chemistryTier = String(body.chemistryTier || 'LFP_CONTAINER_4MWH').toUpperCase();
        if (!CHEMISTRY_TIERS.includes(chemistryTier)) {
          throw createError(400, 'INVALID_CHEMISTRY_TIER', `Unsupported chemistryTier "${chemistryTier}"`);
        }
        const icCheck = validateInterconnectionId(body.interconnectionId);
        if (!icCheck.valid) throw createError(400, 'INVALID_INTERCONNECTION_ID', icCheck.reason);
        const ahjCheck = validateAhjPermitId(body.ahjPermitId);
        if (!ahjCheck.valid) throw createError(400, 'INVALID_AHJ_PERMIT_ID', ahjCheck.reason);
        const ulCheck = validateUl9540aReportId(body.ul9540aReportId);
        if (!ulCheck.valid) throw createError(400, 'INVALID_UL9540A_REPORT_ID', ulCheck.reason);

        const powerMw = Number(body.powerMw ?? 100);
        const capacityMwh = Number(body.capacityMwh ?? 400);
        const estimatedOutageDays = Number(body.estimatedOutageDays ?? 5);
        if (!Number.isFinite(powerMw) || powerMw <= 0 || !Number.isFinite(capacityMwh) || capacityMwh <= 0) {
          throw createError(400, 'VALIDATION_ERROR', 'powerMw and capacityMwh must be positive numbers');
        }
        if (!Number.isFinite(estimatedOutageDays) || estimatedOutageDays < 1 || estimatedOutageDays > 365) {
          throw createError(400, 'VALIDATION_ERROR', 'estimatedOutageDays must be between 1 and 365');
        }
        const dailyDispatchRevenueCents = parseNonNegativeBigIntString(
          body.dailyDispatchRevenueCents,
          'dailyDispatchRevenueCents',
          '4200000'
        );
        const interconnectionLdCents = parseNonNegativeBigIntString(
          body.interconnectionLdCents,
          'interconnectionLdCents',
          '50000000'
        );
        const annualRevenueCents = parseNonNegativeBigIntString(
          body.annualRevenueCents,
          'annualRevenueCents',
          '80000000000'
        );

        const created = store.mutate((s) => {
          const now = new Date().toISOString();
          const site = {
            id: randomId('site'),
            name,
            interconnectionId: icCheck.value,
            ahjPermitId: ahjCheck.value,
            ul9540aReportId: ulCheck.value,
            bessRegion,
            bessDomain,
            chemistryTier,
            powerMw,
            capacityMwh,
            dailyDispatchRevenueCents,
            estimatedOutageDays: Math.floor(estimatedOutageDays),
            interconnectionLdCents,
            annualRevenueCents,
            quarantined: false,
            quarantineReason: null,
            quarantinedBy: null,
            quarantinedAt: null,
            quarantineReleaseCertificate: null,
            status: 'COMMISSIONING',
            createdBy: actor.id,
            certifiedBy: null,
            certifiedAt: null,
            certificate: null,
            createdAt: now,
          };
          s.sites.push(site);
          for (const def of MANDATORY_CONTROLS) {
            s.controls.push({
              id: `ctrl_${site.id}_${def.code}`,
              siteId: site.id,
              bessRegion: site.bessRegion,
              code: def.code,
              pillar: def.pillar,
              title: def.title,
              clause: def.clause,
              nonWaivable: def.nonWaivable,
              status: 'GAP',
              evidenceRef: '',
              updatedBy: actor.id,
              updatedAt: now,
            });
          }
          appendAudit(s, {
            action: 'BESS_SITE_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: site.bessRegion,
            resourceType: 'site',
            resourceId: site.id,
            summary: `Registered BESS site "${site.name}" (${site.interconnectionId} / ${site.ahjPermitId})`,
            details: { ul9540aReportId: site.ul9540aReportId, capacityMwh: site.capacityMwh },
          });
          return site;
        });
        await emitLiveAndWebhook('bess.site.created', { siteId: created.id, name: created.name }, created.bessRegion);
        return sendJson(res, 201, { site: created, gate: evaluateSiteGate(store.getState(), created.id) });
      }

      const siteCertMatch = pathname.match(/^\/api\/sites\/([^/]+)\/certify$/);
      if (method === 'POST' && siteCertMatch) {
        const actor = requireAuth(req, urlObj, 'sites:certify');
        const siteId = decodeURIComponent(siteCertMatch[1]);
        const body = await readJsonBody(req);
        const state = store.getState();
        const site = findSiteOr404(state, siteId);
        requireRegion(actor, site.bessRegion);
        assertDualControl(site.createdBy, actor, `site certification "${site.id}"`);
        const esig = verifyActorEsigReauth(
          actor,
          body.esigPin,
          body.signatureMeaning || 'BESS_SITE_NFPA855_CERTIFIED',
          ['BESS_SITE_NFPA855_CERTIFIED'],
          persistEsigState
        );

        const updated = store.mutate((s) => {
          const target = findSiteOr404(s, siteId);
          target.status = 'CERTIFIED';
          target.certifiedBy = actor.id;
          target.certifiedAt = esig.signedAt;
          target.certificate = signCertificate(s, 'BSST1', {
            siteId: target.id,
            interconnectionId: target.interconnectionId,
            ahjPermitId: target.ahjPermitId,
            ul9540aReportId: target.ul9540aReportId,
            bessRegion: target.bessRegion,
            certifiedBy: actor.id,
            esig,
            certifiedAt: esig.signedAt,
          });
          metrics.certificatesIssued += 1;
          appendAudit(s, {
            action: 'BESS_SITE_CERTIFIED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.bessRegion,
            resourceType: 'site',
            resourceId: target.id,
            summary: `Certified BESS site "${target.name}" with Ed25519 BSST1 certificate`,
            details: { kid: target.certificate.kid, esig },
          });
          return target;
        });
        await emitLiveAndWebhook('bess.site.certified', { siteId: updated.id, kid: updated.certificate.kid }, updated.bessRegion);
        return sendJson(res, 200, {
          site: updated,
          certificate: updated.certificate,
          gate: evaluateSiteGate(store.getState(), updated.id),
        });
      }

      const siteGateMatch = pathname.match(/^\/api\/sites\/([^/]+)\/gate$/);
      if (method === 'GET' && siteGateMatch) {
        const actor = requireAuth(req, urlObj, 'sites:read');
        const siteId = decodeURIComponent(siteGateMatch[1]);
        const state = store.getState();
        const site = findSiteOr404(state, siteId);
        requireRegion(actor, site.bessRegion);
        metrics.gateChecksTotal += 1;
        const gate = evaluateSiteGate(state, siteId);
        return sendJson(res, gate.httpStatus, gate);
      }

      const siteQuarantineMatch = pathname.match(/^\/api\/sites\/([^/]+)\/quarantine$/);
      if (method === 'POST' && siteQuarantineMatch) {
        const actor = requireAuth(req, urlObj, 'governance:freeze');
        const siteId = decodeURIComponent(siteQuarantineMatch[1]);
        const body = await readJsonBody(req);
        const state = store.getState();
        const existing = findSiteOr404(state, siteId);
        requireRegion(actor, existing.bessRegion);
        const reason = String(body.reason || 'Per-Site Emergency Fire-Department Disconnect / AHJ Isolation').trim();

        const updated = store.mutate((s) => {
          const target = findSiteOr404(s, siteId);
          target.quarantined = true;
          target.quarantineReason = reason;
          target.quarantinedBy = actor.id;
          target.quarantinedAt = new Date().toISOString();
          appendAudit(s, {
            action: 'BESS_SITE_QUARANTINED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.bessRegion,
            resourceType: 'site',
            resourceId: target.id,
            summary: `Engaged per-site emergency disconnect quarantine on "${target.name}": ${reason}`,
            details: { reason },
          });
          return target;
        });
        await emitLiveAndWebhook(
          'bess.site.quarantined',
          { siteId: updated.id, reason: updated.quarantineReason },
          updated.bessRegion
        );
        return sendJson(res, 200, {
          site: updated,
          gate: evaluateSiteGate(store.getState(), updated.id),
        });
      }

      const siteReleaseMatch = pathname.match(/^\/api\/sites\/([^/]+)\/release-quarantine$/);
      if (method === 'POST' && siteReleaseMatch) {
        const actor = requireAuth(req, urlObj, 'governance:freeze');
        const siteId = decodeURIComponent(siteReleaseMatch[1]);
        const body = await readJsonBody(req);
        const state = store.getState();
        const existing = findSiteOr404(state, siteId);
        requireRegion(actor, existing.bessRegion);
        if (!existing.quarantined) {
          throw createError(409, 'SITE_NOT_QUARANTINED', `BESS site "${siteId}" is not currently quarantined`);
        }
        assertDualControl(existing.quarantinedBy, actor, `quarantine release on "${existing.id}"`);
        const esig = verifyActorEsigReauth(
          actor,
          body.esigPin,
          body.signatureMeaning || 'BESS_SITE_QUARANTINE_RELEASED',
          ['BESS_SITE_QUARANTINE_RELEASED'],
          persistEsigState
        );

        const updated = store.mutate((s) => {
          const target = findSiteOr404(s, siteId);
          const priorReason = target.quarantineReason;
          target.quarantined = false;
          target.quarantineReason = null;
          target.quarantineReleasedBy = actor.id;
          target.quarantineReleasedAt = esig.signedAt;
          target.quarantineReleaseNotes = String(
            body.releaseNotes || 'AHJ Fire Marshal & Grid OT clearance verified for re-energization'
          ).trim();
          target.quarantineReleaseCertificate = signCertificate(s, 'BSQR1', {
            siteId: target.id,
            interconnectionId: target.interconnectionId,
            ahjPermitId: target.ahjPermitId,
            priorReason,
            releasedBy: actor.id,
            esig,
            releasedAt: esig.signedAt,
          });
          metrics.certificatesIssued += 1;
          appendAudit(s, {
            action: 'BESS_SITE_QUARANTINE_RELEASED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.bessRegion,
            resourceType: 'site',
            resourceId: target.id,
            summary: `Released per-site emergency quarantine on "${target.name}" with Ed25519 BSQR1 cert`,
            details: { kid: target.quarantineReleaseCertificate.kid, esig },
          });
          return target;
        });
        await emitLiveAndWebhook(
          'bess.site.quarantine_released',
          { siteId: updated.id, kid: updated.quarantineReleaseCertificate.kid },
          updated.bessRegion
        );
        return sendJson(res, 200, {
          site: updated,
          certificate: updated.quarantineReleaseCertificate,
          gate: evaluateSiteGate(store.getState(), updated.id),
        });
      }

      // Controls
      if (method === 'GET' && pathname === '/api/controls') {
        const actor = requireAuth(req, urlObj, 'controls:read');
        const siteId = urlObj.searchParams.get('siteId');
        const controls = (store.getState().controls || []).filter(
          (c) => (!siteId || c.siteId === siteId) && canAccessBessRegion(actor, c.bessRegion)
        );
        return sendJson(res, 200, { controls });
      }

      const ctrlPatchMatch = pathname.match(/^\/api\/controls\/([^/]+)$/);
      if (method === 'PATCH' && ctrlPatchMatch) {
        const actor = requireAuth(req, urlObj, 'controls:write');
        const ctrlId = decodeURIComponent(ctrlPatchMatch[1]);
        const body = await readJsonBody(req);
        const nextStatus = String(body.status || '').toUpperCase();
        if (!['IMPLEMENTED', 'IN_PROGRESS', 'GAP'].includes(nextStatus)) {
          throw createError(400, 'INVALID_STATUS', 'Control status must be IMPLEMENTED, IN_PROGRESS, or GAP');
        }
        const state = store.getState();
        const existing = (state.controls || []).find((c) => c.id === ctrlId);
        if (!existing) throw createError(404, 'CONTROL_NOT_FOUND', `Control "${ctrlId}" not found`);
        requireRegion(actor, existing.bessRegion);

        const updated = store.mutate((s) => {
          const rec = s.controls.find((c) => c.id === ctrlId);
          rec.status = nextStatus;
          if (body.evidenceRef !== undefined) rec.evidenceRef = String(body.evidenceRef);
          rec.updatedBy = actor.id;
          rec.updatedAt = new Date().toISOString();
          appendAudit(s, {
            action: 'CONTROL_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: rec.bessRegion,
            resourceType: 'control',
            resourceId: rec.id,
            summary: `Updated control ${rec.code} on ${rec.siteId} to ${rec.status}`,
            details: { code: rec.code, status: rec.status },
          });
          return rec;
        });
        return sendJson(res, 200, { control: updated, gate: evaluateSiteGate(store.getState(), updated.siteId) });
      }

      // BESS Units (Battery Containers / BMS / Inverters)
      if (method === 'GET' && pathname === '/api/bess-units') {
        const actor = requireAuth(req, urlObj, 'bess_units:read');
        const siteId = urlObj.searchParams.get('siteId');
        const state = store.getState();
        const bessUnits = (state.bessUnits || [])
          .filter((u) => (!siteId || u.siteId === siteId) && canAccessBessRegion(actor, u.bessRegion))
          .map((u) => ({ ...u, compliance: evaluateBessUnitCompliance(u, (state.sites || []).find((s) => s.id === u.siteId)) }));
        return sendJson(res, 200, { bessUnits });
      }

      if (method === 'POST' && pathname === '/api/bess-units') {
        const actor = requireAuth(req, urlObj, 'bess_units:write');
        const body = await readJsonBody(req);
        const state = store.getState();
        const site = findSiteOr404(state, body.siteId);
        requireRegion(actor, site.bessRegion);
        const ulCheck = validateUl9540aReportId(body.ul9540aReportId || site.ul9540aReportId);
        if (!ulCheck.valid) throw createError(400, 'INVALID_UL9540A_REPORT_ID', ulCheck.reason);
        const unitTag = String(body.unitTag || '').trim().toUpperCase();
        if (!unitTag) throw createError(400, 'VALIDATION_ERROR', 'BESS unitTag is required');

        const created = store.mutate((s) => {
          const rec = {
            id: randomId('unit'),
            siteId: site.id,
            bessRegion: site.bessRegion,
            unitTag,
            name: String(body.name || `BESS Block ${unitTag}`).trim(),
            ul9540aReportId: ulCheck.value,
            ul9540Listed: Boolean(body.ul9540Listed),
            ul9540aPropagationCleared: Boolean(body.ul9540aPropagationCleared),
            offGasDetectorLflPct: Number(body.offGasDetectorLflPct ?? 15),
            deflagrationControlVerified: Boolean(body.deflagrationControlVerified),
            hardwiredFireDisconnectTested: Boolean(body.hardwiredFireDisconnectTested),
            ul9540aSeparationJustified: Boolean(body.ul9540aSeparationJustified),
            separationDistanceFt: Number(body.separationDistanceFt ?? 10),
            ieee1547CyberProtocol: String(body.ieee1547CyberProtocol || 'IEEE_2030_5_MTLS').toUpperCase(),
            tlsVersion: String(body.tlsVersion || 'TLSv1.3'),
            bmsEmsSegmented: Boolean(body.bmsEmsSegmented),
            signedFirmwareBootVerified: Boolean(body.signedFirmwareBootVerified),
            ieee1547RideThroughPassed: Boolean(body.ieee1547RideThroughPassed),
            unpatchedCriticalCveCount: Number(body.unpatchedCriticalCveCount || 0),
            mtlsCertDaysRemaining: Number(body.mtlsCertDaysRemaining ?? 180),
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            approvedBy: null,
            approvedAt: null,
            certificate: null,
            createdAt: new Date().toISOString(),
          };
          s.bessUnits.push(rec);
          appendAudit(s, {
            action: 'BESS_UNIT_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: site.bessRegion,
            resourceType: 'bess_unit',
            resourceId: rec.id,
            summary: `Registered BESS container/inverter block "${rec.unitTag}" on ${site.id}`,
            details: { ul9540aReportId: rec.ul9540aReportId, ieee1547CyberProtocol: rec.ieee1547CyberProtocol },
          });
          return rec;
        });
        return sendJson(res, 201, {
          bessUnit: created,
          compliance: evaluateBessUnitCompliance(created, site),
        });
      }

      const unitApproveMatch = pathname.match(/^\/api\/bess-units\/([^/]+)\/approve$/);
      if (method === 'POST' && unitApproveMatch) {
        const actor = requireAuth(req, urlObj, 'bess_units:approve');
        const unitId = decodeURIComponent(unitApproveMatch[1]);
        const body = await readJsonBody(req);
        const state = store.getState();
        const existing = (state.bessUnits || []).find((u) => u.id === unitId);
        if (!existing) throw createError(404, 'BESS_UNIT_NOT_FOUND', `BESS unit "${unitId}" not found`);
        const site = findSiteOr404(state, existing.siteId);
        requireRegion(actor, existing.bessRegion);
        assertDualControl(existing.createdBy, actor, `BESS unit "${existing.unitTag}"`);
        const esig = verifyActorEsigReauth(
          actor,
          body.esigPin,
          body.signatureMeaning || 'BESS_UNIT_UL9540A_CLEARED',
          ['BESS_UNIT_UL9540A_CLEARED'],
          persistEsigState
        );

        // Atomic pre-mutation candidate validation with normalized types
        const candidate = { ...existing };
        const boolFields = new Set([
          'ul9540Listed',
          'ul9540aPropagationCleared',
          'deflagrationControlVerified',
          'hardwiredFireDisconnectTested',
          'ul9540aSeparationJustified',
          'bmsEmsSegmented',
          'signedFirmwareBootVerified',
          'ieee1547RideThroughPassed',
        ]);
        const numFields = new Set([
          'offGasDetectorLflPct',
          'separationDistanceFt',
          'unpatchedCriticalCveCount',
          'mtlsCertDaysRemaining',
        ]);
        const patchable = [
          'ul9540Listed',
          'ul9540aPropagationCleared',
          'offGasDetectorLflPct',
          'deflagrationControlVerified',
          'hardwiredFireDisconnectTested',
          'ul9540aSeparationJustified',
          'separationDistanceFt',
          'ieee1547CyberProtocol',
          'tlsVersion',
          'bmsEmsSegmented',
          'signedFirmwareBootVerified',
          'ieee1547RideThroughPassed',
          'unpatchedCriticalCveCount',
          'mtlsCertDaysRemaining',
        ];
        for (const field of patchable) {
          if (body[field] !== undefined) {
            if (boolFields.has(field)) candidate[field] = Boolean(body[field]);
            else if (numFields.has(field)) candidate[field] = Number(body[field]);
            else if (field === 'ieee1547CyberProtocol') candidate[field] = String(body[field]).toUpperCase();
            else candidate[field] = String(body[field]);
          }
        }
        const check = evaluateBessUnitCompliance(candidate, site);
        if (!check.compliant) {
          throw createError(409, 'BESS_UNIT_NON_COMPLIANT', `BESS unit failed safety/OT gate: ${check.reasons.join('; ')}`, {
            reasons: check.reasons,
          });
        }

        const updated = store.mutate((s) => {
          const target = s.bessUnits.find((u) => u.id === unitId);
          for (const field of patchable) {
            if (body[field] !== undefined) target[field] = candidate[field];
          }
          target.status = 'APPROVED';
          target.approvedBy = actor.id;
          target.approvedAt = esig.signedAt;
          target.certificate = signCertificate(s, 'BSUN1', {
            unitId: target.id,
            siteId: target.siteId,
            unitTag: target.unitTag,
            ul9540aReportId: target.ul9540aReportId,
            offGasDetectorLflPct: target.offGasDetectorLflPct,
            ieee1547CyberProtocol: target.ieee1547CyberProtocol,
            approvedBy: actor.id,
            esig,
            approvedAt: esig.signedAt,
          });
          metrics.certificatesIssued += 1;
          appendAudit(s, {
            action: 'BESS_UNIT_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.bessRegion,
            resourceType: 'bess_unit',
            resourceId: target.id,
            summary: `Approved BESS unit "${target.unitTag}" with Ed25519 BSUN1 certificate`,
            details: { kid: target.certificate.kid, esig },
          });
          return target;
        });
        await emitLiveAndWebhook('bess.unit.approved', { siteId: updated.siteId, unitId: updated.id }, updated.bessRegion);
        return sendJson(res, 200, { bessUnit: updated, certificate: updated.certificate });
      }

      // AHJ Fire Inspection, HMA & OT Pentest Audits
      if (method === 'GET' && pathname === '/api/audits') {
        const actor = requireAuth(req, urlObj, 'audits:read');
        const siteId = urlObj.searchParams.get('siteId');
        const audits = (store.getState().audits || [])
          .filter((a) => (!siteId || a.siteId === siteId) && canAccessBessRegion(actor, a.bessRegion))
          .map((a) => ({ ...a, compliance: evaluateCommissioningAuditCompliance(a) }));
        return sendJson(res, 200, { audits });
      }

      if (method === 'POST' && pathname === '/api/audits') {
        const actor = requireAuth(req, urlObj, 'audits:write');
        const body = await readJsonBody(req);
        const site = findSiteOr404(store.getState(), body.siteId);
        requireRegion(actor, site.bessRegion);

        const created = store.mutate((s) => {
          const rec = {
            id: randomId('aud'),
            siteId: site.id,
            bessRegion: site.bessRegion,
            title: String(body.title || 'Annual NFPA 855 AHJ Fire / HMA & OT Audit').trim(),
            assessor: String(body.assessor || 'Local Fire Marshal / PE Assessor').trim(),
            conductedWithinDays: Number(body.conductedWithinDays ?? 14),
            hmaApprovedByAhj: Boolean(body.hmaApprovedByAhj),
            fireDeptTabletopCompleted: Boolean(body.fireDeptTabletopCompleted),
            emergencyDisconnectLiveTripPassed: Boolean(body.emergencyDisconnectLiveTripPassed),
            gasExhaustInterlockTested: Boolean(body.gasExhaustInterlockTested),
            bmsModbusIsolationTested: Boolean(body.bmsModbusIsolationTested),
            openCriticalFindings: Number(body.openCriticalFindings || 0),
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            approvedBy: null,
            approvedAt: null,
            certificate: null,
            createdAt: new Date().toISOString(),
          };
          s.audits.push(rec);
          appendAudit(s, {
            action: 'AHJ_AUDIT_LOGGED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: site.bessRegion,
            resourceType: 'audit',
            resourceId: rec.id,
            summary: `Logged AHJ/HMA commissioning audit "${rec.title}" for ${site.id}`,
            details: { assessor: rec.assessor },
          });
          return rec;
        });
        return sendJson(res, 201, { audit: created, compliance: evaluateCommissioningAuditCompliance(created) });
      }

      const auditApproveMatch = pathname.match(/^\/api\/audits\/([^/]+)\/approve$/);
      if (method === 'POST' && auditApproveMatch) {
        const actor = requireAuth(req, urlObj, 'audits:approve');
        const auditId = decodeURIComponent(auditApproveMatch[1]);
        const body = await readJsonBody(req);
        const state = store.getState();
        const existing = (state.audits || []).find((a) => a.id === auditId);
        if (!existing) throw createError(404, 'AUDIT_NOT_FOUND', `Audit "${auditId}" not found`);
        requireRegion(actor, existing.bessRegion);
        assertDualControl(existing.createdBy, actor, `AHJ audit "${existing.id}"`);
        const esig = verifyActorEsigReauth(
          actor,
          body.esigPin,
          body.signatureMeaning || 'AHJ_HMA_COMMISSIONING_APPROVED',
          ['AHJ_HMA_COMMISSIONING_APPROVED'],
          persistEsigState
        );

        const candidate = { ...existing };
        const auditNumFields = new Set(['conductedWithinDays', 'openCriticalFindings']);
        const patchable = [
          'conductedWithinDays',
          'hmaApprovedByAhj',
          'fireDeptTabletopCompleted',
          'emergencyDisconnectLiveTripPassed',
          'gasExhaustInterlockTested',
          'bmsModbusIsolationTested',
          'openCriticalFindings',
        ];
        for (const f of patchable) {
          if (body[f] !== undefined) {
            candidate[f] = auditNumFields.has(f) ? Number(body[f]) : Boolean(body[f]);
          }
        }
        const check = evaluateCommissioningAuditCompliance(candidate);
        if (!check.compliant) {
          throw createError(409, 'AUDIT_NON_COMPLIANT', `AHJ commissioning audit failed: ${check.reasons.join('; ')}`, {
            reasons: check.reasons,
          });
        }

        const updated = store.mutate((s) => {
          const target = s.audits.find((a) => a.id === auditId);
          for (const f of patchable) {
            if (body[f] !== undefined) target[f] = candidate[f];
          }
          target.status = 'APPROVED';
          target.approvedBy = actor.id;
          target.approvedAt = esig.signedAt;
          target.certificate = signCertificate(s, 'BSAU1', {
            auditId: target.id,
            siteId: target.siteId,
            assessor: target.assessor,
            approvedBy: actor.id,
            esig,
            approvedAt: esig.signedAt,
          });
          metrics.certificatesIssued += 1;
          appendAudit(s, {
            action: 'AHJ_AUDIT_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.bessRegion,
            resourceType: 'audit',
            resourceId: target.id,
            summary: `Approved AHJ/HMA commissioning audit "${target.title}" with Ed25519 BSAU1 cert`,
            details: { kid: target.certificate.kid, esig },
          });
          return target;
        });
        return sendJson(res, 200, { audit: updated, certificate: updated.certificate });
      }

      // Signed BMS/Inverter OTA & Thermal Safety Interlock Tests
      if (method === 'GET' && pathname === '/api/firmware-interlocks') {
        const actor = requireAuth(req, urlObj, 'firmware_interlocks:read');
        const siteId = urlObj.searchParams.get('siteId');
        const firmwareInterlocks = (store.getState().firmwareInterlocks || [])
          .filter((f) => (!siteId || f.siteId === siteId) && canAccessBessRegion(actor, f.bessRegion))
          .map((f) => ({ ...f, compliance: evaluateFirmwareOrInterlockCompliance(f) }));
        return sendJson(res, 200, { firmwareInterlocks });
      }

      if (method === 'POST' && pathname === '/api/firmware-interlocks') {
        const actor = requireAuth(req, urlObj, 'firmware_interlocks:write');
        const body = await readJsonBody(req);
        const site = findSiteOr404(store.getState(), body.siteId);
        requireRegion(actor, site.bessRegion);
        const recordType = String(body.recordType || 'SIGNED_BMS_INVERTER_OTA').toUpperCase();
        if (!['SIGNED_BMS_INVERTER_OTA', 'THERMAL_SAFETY_INTERLOCK_TEST'].includes(recordType)) {
          throw createError(400, 'INVALID_RECORD_TYPE', 'recordType must be SIGNED_BMS_INVERTER_OTA or THERMAL_SAFETY_INTERLOCK_TEST');
        }

        const created = store.mutate((s) => {
          const rec = {
            id: randomId('fwi'),
            siteId: site.id,
            bessRegion: site.bessRegion,
            recordType,
            title: String(body.title || `${recordType} Release`).trim(),
            firmwareVersion: body.firmwareVersion || null,
            signatureVerified: Boolean(body.signatureVerified),
            ul9540RevalidationCleared: Boolean(body.ul9540RevalidationCleared),
            rollbackImageVerified: Boolean(body.rollbackImageVerified),
            cveSeverity: body.cveSeverity ? String(body.cveSeverity).toUpperCase() : 'CRITICAL',
            patchAgeDays: Number(body.patchAgeDays ?? 5),
            canaryBlockPct: Number(body.canaryBlockPct ?? 10),
            offlineAvEngines: Number(body.offlineAvEngines ?? 2),
            gasSensorCalibrated: Boolean(body.gasSensorCalibrated),
            bmsContactorTripMs: Number(body.bmsContactorTripMs ?? 850),
            firePanelShuntTripVerified: Boolean(body.firePanelShuntTripVerified),
            deflagrationVentUnobstructed: Boolean(body.deflagrationVentUnobstructed),
            dualControlWitnessed: Boolean(body.dualControlWitnessed),
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            approvedBy: null,
            approvedAt: null,
            certificate: null,
            createdAt: new Date().toISOString(),
          };
          s.firmwareInterlocks.push(rec);
          appendAudit(s, {
            action: 'FIRMWARE_INTERLOCK_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: site.bessRegion,
            resourceType: 'firmware_interlock',
            resourceId: rec.id,
            summary: `Created ${rec.recordType} record "${rec.title}" for ${site.id}`,
            details: { recordType: rec.recordType },
          });
          return rec;
        });
        return sendJson(res, 201, {
          firmwareInterlock: created,
          compliance: evaluateFirmwareOrInterlockCompliance(created),
        });
      }

      const fwApproveMatch = pathname.match(/^\/api\/firmware-interlocks\/([^/]+)\/approve$/);
      if (method === 'POST' && fwApproveMatch) {
        const actor = requireAuth(req, urlObj, 'firmware_interlocks:approve');
        const recId = decodeURIComponent(fwApproveMatch[1]);
        const body = await readJsonBody(req);
        const state = store.getState();
        const existing = (state.firmwareInterlocks || []).find((f) => f.id === recId);
        if (!existing) throw createError(404, 'FIRMWARE_INTERLOCK_NOT_FOUND', `Record "${recId}" not found`);
        requireRegion(actor, existing.bessRegion);
        assertDualControl(existing.createdBy, actor, `firmware/interlock "${existing.id}"`);
        const esig = verifyActorEsigReauth(
          actor,
          body.esigPin,
          body.signatureMeaning || 'BMS_INVERTER_OTA_INTERLOCK_APPROVED',
          ['BMS_INVERTER_OTA_INTERLOCK_APPROVED'],
          persistEsigState
        );

        const candidate = { ...existing };
        const fwNumFields = new Set(['patchAgeDays', 'canaryBlockPct', 'offlineAvEngines', 'bmsContactorTripMs']);
        const fwBoolFields = new Set([
          'signatureVerified',
          'ul9540RevalidationCleared',
          'rollbackImageVerified',
          'gasSensorCalibrated',
          'firePanelShuntTripVerified',
          'deflagrationVentUnobstructed',
          'dualControlWitnessed',
        ]);
        const patchable = [
          'signatureVerified',
          'ul9540RevalidationCleared',
          'rollbackImageVerified',
          'cveSeverity',
          'patchAgeDays',
          'canaryBlockPct',
          'offlineAvEngines',
          'gasSensorCalibrated',
          'bmsContactorTripMs',
          'firePanelShuntTripVerified',
          'deflagrationVentUnobstructed',
          'dualControlWitnessed',
        ];
        for (const f of patchable) {
          if (body[f] !== undefined) {
            if (fwNumFields.has(f)) candidate[f] = Number(body[f]);
            else if (fwBoolFields.has(f)) candidate[f] = Boolean(body[f]);
            else candidate[f] = String(body[f]).toUpperCase();
          }
        }
        const check = evaluateFirmwareOrInterlockCompliance(candidate);
        if (!check.compliant) {
          throw createError(409, 'FIRMWARE_INTERLOCK_NON_COMPLIANT', `Failed gate: ${check.reasons.join('; ')}`, {
            reasons: check.reasons,
          });
        }

        const updated = store.mutate((s) => {
          const target = s.firmwareInterlocks.find((f) => f.id === recId);
          for (const f of patchable) {
            if (body[f] !== undefined) target[f] = candidate[f];
          }
          target.status = 'APPROVED';
          target.approvedBy = actor.id;
          target.approvedAt = esig.signedAt;
          target.certificate = signCertificate(s, 'BSFW1', {
            recordId: target.id,
            siteId: target.siteId,
            recordType: target.recordType,
            firmwareVersion: target.firmwareVersion,
            bmsContactorTripMs: target.bmsContactorTripMs,
            approvedBy: actor.id,
            esig,
            approvedAt: esig.signedAt,
          });
          metrics.certificatesIssued += 1;
          appendAudit(s, {
            action: 'FIRMWARE_INTERLOCK_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.bessRegion,
            resourceType: 'firmware_interlock',
            resourceId: target.id,
            summary: `Approved ${target.recordType} "${target.title}" with Ed25519 BSFW1 cert`,
            details: { kid: target.certificate.kid, esig },
          });
          return target;
        });
        return sendJson(res, 200, { firmwareInterlock: updated, certificate: updated.certificate });
      }

      // Incidents (Thermal Runaway / Off-Gas / Inverter Cyber)
      if (method === 'GET' && pathname === '/api/incidents') {
        const actor = requireAuth(req, urlObj, 'incidents:read');
        const siteId = urlObj.searchParams.get('siteId');
        const incidents = (store.getState().incidents || []).filter(
          (i) => (!siteId || i.siteId === siteId) && canAccessBessRegion(actor, i.bessRegion)
        );
        return sendJson(res, 200, { incidents });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const actor = requireAuth(req, urlObj, 'incidents:write');
        const body = await readJsonBody(req);
        const site = findSiteOr404(store.getState(), body.siteId);
        requireRegion(actor, site.bessRegion);
        const detectedAt = body.detectedAt || new Date().toISOString();
        const dl = evaluateBessIncidentDeadlines({
          detectedAt,
          incidentType: body.incidentType || 'THERMAL_RUNAWAY_OFFGAS',
        });

        const created = store.mutate((s) => {
          const rec = {
            id: randomId('inc'),
            siteId: site.id,
            bessRegion: site.bessRegion,
            incidentType: dl.incidentType,
            title: String(body.title || 'BESS Thermal / Grid Cyber Incident').trim(),
            severity: String(body.severity || 'CRITICAL').toUpperCase(),
            status: 'OPEN',
            detectedAt,
            ahjFireDeadlineAt: dl.ahjFireDeadlineAt,
            utilityIsoDeadlineAt: dl.utilityIsoDeadlineAt,
            doeNis2DeadlineAt: dl.doeNis2DeadlineAt,
            fullReportDeadlineAt: dl.fullReportDeadlineAt,
            createdBy: actor.id,
            closedBy: null,
            closedAt: null,
            closureNotes: null,
            certificate: null,
            createdAt: new Date().toISOString(),
          };
          s.incidents.push(rec);
          appendAudit(s, {
            action: 'BESS_INCIDENT_REPORTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: site.bessRegion,
            resourceType: 'incident',
            resourceId: rec.id,
            summary: `Reported ${rec.incidentType} incident "${rec.title}" (15m/1h/24h regulatory clock started)`,
            details: { ahjFireDeadlineAt: rec.ahjFireDeadlineAt, doeNis2DeadlineAt: rec.doeNis2DeadlineAt },
          });
          return rec;
        });
        await emitLiveAndWebhook('bess.incident.opened', { siteId: site.id, incidentId: created.id, type: created.incidentType }, site.bessRegion);
        return sendJson(res, 201, { incident: created, gate: evaluateSiteGate(store.getState(), site.id) });
      }

      const incCloseMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/);
      if (method === 'POST' && incCloseMatch) {
        const actor = requireAuth(req, urlObj, 'incidents:close');
        const incId = decodeURIComponent(incCloseMatch[1]);
        const body = await readJsonBody(req);
        const state = store.getState();
        const existing = (state.incidents || []).find((i) => i.id === incId);
        if (!existing) throw createError(404, 'INCIDENT_NOT_FOUND', `Incident "${incId}" not found`);
        requireRegion(actor, existing.bessRegion);
        if (existing.status === 'CLOSED') {
          throw createError(409, 'INCIDENT_ALREADY_CLOSED', `Incident "${incId}" is already closed`);
        }
        assertDualControl(existing.createdBy, actor, `incident closure "${existing.id}"`);
        const esig = verifyActorEsigReauth(
          actor,
          body.esigPin,
          body.signatureMeaning || 'BESS_THERMAL_CYBER_INCIDENT_CLOSED',
          ['BESS_THERMAL_CYBER_INCIDENT_CLOSED'],
          persistEsigState
        );

        const updated = store.mutate((s) => {
          const target = s.incidents.find((i) => i.id === incId);
          target.status = 'CLOSED';
          target.closedBy = actor.id;
          target.closedAt = esig.signedAt;
          target.closureNotes = String(body.closureNotes || 'AHJ Fire-Marshal & Utility root-cause clearance verified').trim();
          target.certificate = signCertificate(s, 'BSIN1', {
            incidentId: target.id,
            siteId: target.siteId,
            incidentType: target.incidentType,
            closedBy: actor.id,
            esig,
            closedAt: esig.signedAt,
          });
          metrics.certificatesIssued += 1;
          appendAudit(s, {
            action: 'BESS_INCIDENT_CLOSED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.bessRegion,
            resourceType: 'incident',
            resourceId: target.id,
            summary: `Closed BESS incident "${target.title}" with Ed25519 BSIN1 certificate`,
            details: { kid: target.certificate.kid, esig },
          });
          return target;
        });
        await emitLiveAndWebhook('bess.incident.closed', { siteId: updated.siteId, incidentId: updated.id }, updated.bessRegion);
        return sendJson(res, 200, {
          incident: updated,
          certificate: updated.certificate,
          gate: evaluateSiteGate(store.getState(), updated.siteId),
        });
      }

      // BESS OEMs / EPC Vendors
      if (method === 'GET' && pathname === '/api/vendors') {
        const actor = requireAuth(req, urlObj, 'vendors:read');
        const siteId = urlObj.searchParams.get('siteId');
        const vendors = (store.getState().vendors || []).filter(
          (v) => (!siteId || v.siteId === siteId) && canAccessBessRegion(actor, v.bessRegion)
        );
        return sendJson(res, 200, { vendors });
      }

      if (method === 'POST' && pathname === '/api/vendors') {
        const actor = requireAuth(req, urlObj, 'vendors:write');
        const body = await readJsonBody(req);
        const site = findSiteOr404(store.getState(), body.siteId);
        requireRegion(actor, site.bessRegion);
        if (!body.name) throw createError(400, 'VALIDATION_ERROR', 'Vendor name is required');

        const created = store.mutate((s) => {
          const rec = {
            id: randomId('ven'),
            siteId: site.id,
            bessRegion: site.bessRegion,
            name: String(body.name).trim(),
            category: String(body.category || 'BESS_INVERTER_BMS_OEM').toUpperCase(),
            ul9540aCertified: Boolean(body.ul9540aCertified),
            iec62443Certified: Boolean(body.iec62443Certified),
            sbomSubmitted: Boolean(body.sbomSubmitted),
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            approvedBy: null,
            approvedAt: null,
            certificate: null,
            createdAt: new Date().toISOString(),
          };
          s.vendors.push(rec);
          appendAudit(s, {
            action: 'BESS_VENDOR_ADDED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: site.bessRegion,
            resourceType: 'vendor',
            resourceId: rec.id,
            summary: `Added BESS OEM/EPC vendor "${rec.name}" to ${site.id}`,
            details: { category: rec.category },
          });
          return rec;
        });
        return sendJson(res, 201, { vendor: created });
      }

      const vendorApproveMatch = pathname.match(/^\/api\/vendors\/([^/]+)\/approve$/);
      if (method === 'POST' && vendorApproveMatch) {
        const actor = requireAuth(req, urlObj, 'vendors:approve');
        const venId = decodeURIComponent(vendorApproveMatch[1]);
        const body = await readJsonBody(req);
        const state = store.getState();
        const existing = (state.vendors || []).find((v) => v.id === venId);
        if (!existing) throw createError(404, 'VENDOR_NOT_FOUND', `Vendor "${venId}" not found`);
        requireRegion(actor, existing.bessRegion);
        assertDualControl(existing.createdBy, actor, `vendor "${existing.name}"`);
        const esig = verifyActorEsigReauth(
          actor,
          body.esigPin,
          body.signatureMeaning || 'BESS_OEM_EPC_VENDOR_APPROVED',
          ['BESS_OEM_EPC_VENDOR_APPROVED'],
          persistEsigState
        );

        const updated = store.mutate((s) => {
          const target = s.vendors.find((v) => v.id === venId);
          target.status = 'APPROVED';
          target.approvedBy = actor.id;
          target.approvedAt = esig.signedAt;
          target.certificate = signCertificate(s, 'BSVN1', {
            vendorId: target.id,
            siteId: target.siteId,
            name: target.name,
            category: target.category,
            approvedBy: actor.id,
            esig,
            approvedAt: esig.signedAt,
          });
          metrics.certificatesIssued += 1;
          appendAudit(s, {
            action: 'BESS_VENDOR_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.bessRegion,
            resourceType: 'vendor',
            resourceId: target.id,
            summary: `Approved BESS OEM/EPC vendor "${target.name}" with Ed25519 BSVN1 cert`,
            details: { kid: target.certificate.kid, esig },
          });
          return target;
        });
        return sendJson(res, 200, {
          vendor: updated,
          certificate: updated.certificate,
          gate: evaluateSiteGate(store.getState(), updated.siteId),
        });
      }

      // Alternative Engineering Waivers (Non-Waivable Statutory Safety Controls Hard-Blocked 403)
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, urlObj, 'waivers:read');
        const waivers = (store.getState().waivers || []).filter((w) => canAccessBessRegion(actor, w.bessRegion));
        return sendJson(res, 200, { waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, urlObj, 'waivers:write');
        const body = await readJsonBody(req);
        const site = findSiteOr404(store.getState(), body.siteId);
        requireRegion(actor, site.bessRegion);
        const controlCode = String(body.controlCode || '').trim().toUpperCase();
        const def = MANDATORY_CONTROLS.find((c) => c.code === controlCode);
        if (!def) throw createError(400, 'UNKNOWN_CONTROL_CODE', `Unknown control code "${controlCode}"`);
        if (NON_WAIVABLE_CODES.has(controlCode)) {
          throw createError(
            403,
            'NON_WAIVABLE_CONTROL',
            `Statutory NFPA 855 / IEEE 1547 life-safety control "${controlCode}" cannot be waived`
          );
        }
        const rawDuration = body.durationDays !== undefined ? Number(body.durationDays) : 30;
        if (!Number.isFinite(rawDuration) || rawDuration < 1 || rawDuration > 90) {
          throw createError(400, 'VALIDATION_ERROR', 'Waiver durationDays must be a finite number between 1 and 90');
        }
        const durationDays = Math.floor(rawDuration);
        const nowMs = Date.now();
        const maxWaiverMs = nowMs + 90 * 86400 * 1000;
        let expiresAt = new Date(nowMs + durationDays * 86400 * 1000).toISOString();
        if (body.expiresAt !== undefined && body.expiresAt !== null && body.expiresAt !== '') {
          const parsedExpMs = new Date(body.expiresAt).getTime();
          if (!Number.isFinite(parsedExpMs)) {
            throw createError(400, 'VALIDATION_ERROR', 'Waiver expiresAt must be a valid ISO-8601 timestamp');
          }
          if (parsedExpMs <= nowMs) {
            throw createError(400, 'VALIDATION_ERROR', 'Waiver expiresAt must be in the future');
          }
          if (parsedExpMs > maxWaiverMs + 60000) {
            throw createError(400, 'WAIVER_DURATION_CAP_EXCEEDED', 'Statutory alternative engineering waivers cannot exceed 90 days');
          }
          expiresAt = new Date(parsedExpMs).toISOString();
        }

        const created = store.mutate((s) => {
          const rec = {
            id: randomId('wav'),
            siteId: site.id,
            bessRegion: site.bessRegion,
            controlCode,
            compensatingControl: String(body.compensatingControl || '24/7 fire-watch & continuous SCADA monitoring').trim(),
            durationDays,
            expiresAt,
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            approvedBy: null,
            approvedAt: null,
            certificate: null,
            createdAt: new Date().toISOString(),
          };
          s.waivers.push(rec);
          appendAudit(s, {
            action: 'WAIVER_REQUESTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: site.bessRegion,
            resourceType: 'waiver',
            resourceId: rec.id,
            summary: `Requested ${durationDays}d alternative control waiver for ${controlCode} on ${site.id}`,
            details: { controlCode, expiresAt },
          });
          return rec;
        });
        return sendJson(res, 201, { waiver: created });
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        const actor = requireAuth(req, urlObj, 'waivers:approve');
        const wavId = decodeURIComponent(waiverApproveMatch[1]);
        const body = await readJsonBody(req);
        const state = store.getState();
        const existing = (state.waivers || []).find((w) => w.id === wavId);
        if (!existing) throw createError(404, 'WAIVER_NOT_FOUND', `Waiver "${wavId}" not found`);
        requireRegion(actor, existing.bessRegion);
        if (NON_WAIVABLE_CODES.has(existing.controlCode)) {
          throw createError(403, 'NON_WAIVABLE_CONTROL', `Control "${existing.controlCode}" is non-waivable`);
        }
        assertDualControl(existing.createdBy, actor, `waiver "${existing.id}"`);
        const esig = verifyActorEsigReauth(
          actor,
          body.esigPin,
          body.signatureMeaning || 'BESS_ALTERNATIVE_WAIVER_APPROVED',
          ['BESS_ALTERNATIVE_WAIVER_APPROVED'],
          persistEsigState
        );

        const updated = store.mutate((s) => {
          const target = s.waivers.find((w) => w.id === wavId);
          target.status = 'APPROVED';
          target.approvedBy = actor.id;
          target.approvedAt = esig.signedAt;
          target.certificate = signCertificate(s, 'BSWA1', {
            waiverId: target.id,
            siteId: target.siteId,
            controlCode: target.controlCode,
            expiresAt: target.expiresAt,
            approvedBy: actor.id,
            esig,
            approvedAt: esig.signedAt,
          });
          metrics.certificatesIssued += 1;
          appendAudit(s, {
            action: 'WAIVER_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.bessRegion,
            resourceType: 'waiver',
            resourceId: target.id,
            summary: `Approved alternative engineering waiver for ${target.controlCode} with Ed25519 BSWA1 cert`,
            details: { kid: target.certificate.kid, esig },
          });
          return target;
        });
        return sendJson(res, 200, {
          waiver: updated,
          certificate: updated.certificate,
          gate: evaluateSiteGate(store.getState(), updated.siteId),
        });
      }

      // Governance Global Emergency Freeze / Unfreeze
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, urlObj, 'governance:freeze');
        const body = await readJsonBody(req);
        const reason = String(body.reason || 'AHJ Fire-Safety / Utility Emergency Energization Freeze').trim();
        const gov = store.mutate((s) => {
          s.governance = {
            globalFreeze: true,
            freezeReason: reason,
            frozenBy: actor.id,
            frozenAt: new Date().toISOString(),
          };
          appendAudit(s, {
            action: 'GLOBAL_BESS_FREEZE_ACTIVATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'governance',
            resourceId: 'global',
            summary: `Activated global BESS energization freeze: ${reason}`,
            details: { reason },
          });
          return s.governance;
        });
        await emitLiveAndWebhook('bess.governance.frozen', gov, 'ALL');
        return sendJson(res, 200, { governance: gov });
      }

      if (method === 'POST' && pathname === '/api/governance/unfreeze') {
        const actor = requireAuth(req, urlObj, 'governance:freeze');
        const gov = store.mutate((s) => {
          s.governance = {
            globalFreeze: false,
            freezeReason: null,
            frozenBy: null,
            frozenAt: null,
            unfrozenBy: actor.id,
            unfrozenAt: new Date().toISOString(),
          };
          appendAudit(s, {
            action: 'GLOBAL_BESS_FREEZE_LIFTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'governance',
            resourceId: 'global',
            summary: 'Lifted global BESS energization freeze',
            details: {},
          });
          return s.governance;
        });
        await emitLiveAndWebhook('bess.governance.unfrozen', gov, 'ALL');
        return sendJson(res, 200, { governance: gov });
      }

      // 24h Continuous Posture Radar
      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, urlObj, 'radar:run');
        const body = await readJsonBody(req);
        const state = store.getState();
        if (
          !body.force &&
          state.radar &&
          state.radar.lastRunAt &&
          Date.now() - new Date(state.radar.lastRunAt).getTime() < RADAR_COOLDOWN_MS
        ) {
          const retryAfterSeconds = Math.max(
            1,
            Math.ceil((RADAR_COOLDOWN_MS - (Date.now() - new Date(state.radar.lastRunAt).getTime())) / 1000)
          );
          throw createError(
            429,
            'RADAR_COOLDOWN_ACTIVE',
            `24h Posture Radar cooldown active (${retryAfterSeconds}s remaining); pass {"force":true} to override`,
            { retryAfterSeconds }
          );
        }
        const summary = computePortfolioSummary(state, actor.regionScope);
        const result = store.mutate((s) => {
          const ranAt = new Date().toISOString();
          const cert = signCertificate(s, 'BSPR1', {
            ranAt,
            ranBy: actor.id,
            regionScope: summary.regionScope,
            totalSites: summary.totalSites,
            passedSites: summary.passedSites,
            blockedSites: summary.blockedSites,
            totalBlockers: summary.totalBlockers,
            totalCapacityMwh: summary.totalCapacityMwh,
            totalExposureCents: summary.totalExposureCents,
          });
          metrics.certificatesIssued += 1;
          s.radar.lastRunAt = ranAt;
          s.radar.lastCert = cert;
          s.radar.history.unshift({
            ranAt,
            ranBy: actor.id,
            passedSites: summary.passedSites,
            blockedSites: summary.blockedSites,
            totalBlockers: summary.totalBlockers,
            kid: cert.kid,
          });
          s.radar.history = s.radar.history.slice(0, 50);
          appendAudit(s, {
            action: 'POSTURE_RADAR_EXECUTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: summary.regionScope,
            resourceType: 'radar',
            resourceId: 'portfolio',
            summary: `Executed BESS Posture Radar: ${summary.passedSites}/${summary.totalSites} sites cleared, ${summary.totalBlockers} blockers`,
            details: { kid: cert.kid },
          });
          return { ranAt, summary, certificate: cert };
        });
        await emitLiveAndWebhook('bess.radar.completed', { ranAt: result.ranAt, passedSites: summary.passedSites, totalBlockers: summary.totalBlockers }, summary.regionScope);
        return sendJson(res, 200, result);
      }

      // Signing Key Rotation
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, urlObj, 'keys:rotate');
        const nextKey = store.mutate((s) => {
          const next = rotateSigningKey(s, actor);
          appendAudit(s, {
            action: 'ED25519_JWKS_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'jwks',
            resourceId: next.kid,
            summary: `Rotated Ed25519 signing key to ${next.kid} (dual-key JWKS grace active)`,
            details: { kid: next.kid },
          });
          return next;
        });
        return sendJson(res, 200, { activeKid: nextKey.kid, jwks: getJwksDocument(store.getState()) });
      }

      // 10-Year AES-256-GCM AAD AHJ / UL 9540A Evidence Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, urlObj, 'vault:read');
        const siteId = urlObj.searchParams.get('siteId');
        const state = store.getState();
        const records = ((state.vault && state.vault.records) || [])
          .filter((r) => (!siteId || r.siteId === siteId) && canAccessBessRegion(actor, r.bessRegion))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, {
          activeKekId: state.vault ? state.vault.activeKekId : null,
          records,
        });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, urlObj, 'vault:write');
        const body = await readJsonBody(req);
        const site = findSiteOr404(store.getState(), body.siteId);
        requireRegion(actor, site.bessRegion);
        const meta = store.mutate((s) => {
          const m = storeVaultDocument(
            s,
            {
              siteId: site.id,
              bessRegion: site.bessRegion,
              artifactType: body.artifactType,
              title: body.title,
              content: body.content,
              retentionMonths: body.retentionMonths,
              retentionUntil: body.retentionUntil,
              legalHold: body.legalHold,
              legalHoldReason: body.legalHoldReason,
            },
            actor
          );
          appendAudit(s, {
            action: 'VAULT_DOCUMENT_STORED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: site.bessRegion,
            resourceType: 'vault',
            resourceId: m.id,
            summary: `Encrypted BESS AHJ/UL 9540A artifact "${m.title}" (${m.retentionMonths}m retention)`,
            details: { sha256: m.sha256, kekId: m.kekId },
          });
          return m;
        });
        return sendJson(res, 201, { record: meta });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, urlObj, 'vault:rotate');
        const resRot = store.mutate((s) => {
          const r = rotateVaultKek(s, actor);
          appendAudit(s, {
            action: 'VAULT_KEK_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'vault',
            resourceId: r.newKekId,
            summary: `Rotated Vault KEK from ${r.oldKekId} to ${r.newKekId} (${r.rewrapped} DEKs rewrapped)`,
            details: r,
          });
          return r;
        });
        return sendJson(res, 200, resRot);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        const actor = requireAuth(req, urlObj, 'vault:decrypt');
        const recId = decodeURIComponent(vaultDecryptMatch[1]);
        const state = store.getState();
        const found = ((state.vault && state.vault.records) || []).find((r) => r.id === recId);
        if (found) requireRegion(actor, found.bessRegion);
        const decrypted = decryptVaultDocument(state, recId);
        store.mutate((s) => {
          appendAudit(s, {
            action: 'VAULT_DOCUMENT_DECRYPTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: decrypted.bessRegion,
            resourceType: 'vault',
            resourceId: decrypted.id,
            summary: `Decrypted BESS AHJ vault document "${decrypted.title}"`,
            details: { sha256: decrypted.sha256 },
          });
        });
        return sendJson(res, 200, { record: decrypted });
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, urlObj, 'vault:hold');
        const recId = decodeURIComponent(vaultHoldMatch[1]);
        const body = await readJsonBody(req);
        const found = ((store.getState().vault && store.getState().vault.records) || []).find((r) => r.id === recId);
        if (found) requireRegion(actor, found.bessRegion);
        const meta = store.mutate((s) => {
          const m = setVaultLegalHold(s, recId, body.legalHold !== false, body.reason);
          appendAudit(s, {
            action: m.legalHold ? 'VAULT_LEGAL_HOLD_SET' : 'VAULT_LEGAL_HOLD_RELEASED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: m.bessRegion,
            resourceType: 'vault',
            resourceId: m.id,
            summary: `${m.legalHold ? 'Applied' : 'Released'} regulatory legal hold on vault document ${m.id}`,
            details: { legalHold: m.legalHold, reason: m.legalHoldReason },
          });
          return m;
        });
        return sendJson(res, 200, { record: meta });
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if ((method === 'POST' && vaultShredMatch) || (method === 'DELETE' && pathname.match(/^\/api\/vault\/([^/]+)$/))) {
        const actor = requireAuth(req, urlObj, 'vault:shred');
        const recId = decodeURIComponent((vaultShredMatch || pathname.match(/^\/api\/vault\/([^/]+)$/))[1]);
        const body = method === 'POST' ? await readJsonBody(req) : {};
        const found = ((store.getState().vault && store.getState().vault.records) || []).find((r) => r.id === recId);
        if (found) requireRegion(actor, found.bessRegion);
        const meta = store.mutate((s) => {
          const m = shredVaultDocument(s, recId, { overrideRetention: Boolean(body.overrideRetention) });
          appendAudit(s, {
            action: 'VAULT_DOCUMENT_SHREDDED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: m.bessRegion,
            resourceType: 'vault',
            resourceId: m.id,
            summary: `Cryptographically shredded vault document "${m.title}"`,
            details: { shreddedAt: m.shreddedAt },
          });
          return m;
        });
        return sendJson(res, 200, { record: meta });
      }

      // Portal Admin Endpoints
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, urlObj, 'portal:admin');
        const invites = (store.getState().portalInvites || [])
          .filter((i) => canAccessBessRegion(actor, i.bessRegion))
          .map(({ pinHash, ...rest }) => rest);
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, urlObj, 'portal:admin');
        const body = await readJsonBody(req);
        const site = findSiteOr404(store.getState(), body.siteId);
        requireRegion(actor, site.bessRegion);
        const hasExplicitPin = body.pin !== undefined && body.pin !== null && String(body.pin).trim() !== '';
        const pin = hasExplicitPin ? String(body.pin).trim() : String(crypto.randomInt(100000, 1000000));
        if (pin.length < 4) {
          throw createError(400, 'VALIDATION_ERROR', 'Portal access PIN must be at least 4 characters');
        }
        let expiresAt = new Date(Date.now() + 7 * 86400 * 1000).toISOString();
        if (body.expiresAt !== undefined && body.expiresAt !== null && body.expiresAt !== '') {
          const expMs = new Date(body.expiresAt).getTime();
          if (!Number.isFinite(expMs) || expMs <= Date.now()) {
            throw createError(400, 'VALIDATION_ERROR', 'Portal invite expiresAt must be a valid future ISO-8601 timestamp');
          }
          expiresAt = new Date(expMs).toISOString();
        }
        const invite = store.mutate((s) => {
          const rec = {
            id: randomId('pinv'),
            siteId: site.id,
            bessRegion: site.bessRegion,
            partnerName: String(body.partnerName || 'Local Fire Marshal / AHJ Inspector').trim(),
            partnerType: String(body.partnerType || 'AHJ_FIRE_MARSHAL').toUpperCase(),
            pinHash: hashSecretPin(pin),
            status: 'ACTIVE',
            expiresAt,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          s.portalInvites.unshift(rec);
          appendAudit(s, {
            action: 'PORTAL_INVITE_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: site.bessRegion,
            resourceType: 'portal_invite',
            resourceId: rec.id,
            summary: `Created zero-leakage AHJ/Utility portal invite for "${rec.partnerName}" on ${site.id}`,
            details: { partnerType: rec.partnerType },
          });
          return rec;
        });
        const { pinHash, ...safeInvite } = invite;
        const responsePayload = { invite: safeInvite };
        if (!hasExplicitPin) responsePayload.generatedPin = pin;
        return sendJson(res, 201, responsePayload);
      }

      const inviteRevokeMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && inviteRevokeMatch) {
        const actor = requireAuth(req, urlObj, 'portal:admin');
        const inviteId = decodeURIComponent(inviteRevokeMatch[1]);
        const existingInv = (store.getState().portalInvites || []).find((i) => i.id === inviteId);
        if (!existingInv) throw createError(404, 'INVITE_NOT_FOUND', `Portal invite "${inviteId}" not found`);
        requireRegion(actor, existingInv.bessRegion);
        const updated = store.mutate((s) => {
          const inv = (s.portalInvites || []).find((i) => i.id === inviteId);
          inv.status = 'REVOKED';
          inv.revokedBy = actor.id;
          inv.revokedAt = new Date().toISOString();
          appendAudit(s, {
            action: 'PORTAL_INVITE_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: inv.bessRegion,
            resourceType: 'portal_invite',
            resourceId: inv.id,
            summary: `Revoked external portal invite ${inv.id}`,
            details: {},
          });
          return inv;
        });
        const { pinHash, ...safeInvite } = updated;
        return sendJson(res, 200, { invite: safeInvite });
      }

      if (method === 'POST' && pathname === '/api/portal/tokens/revoke-jti') {
        const actor = requireAuth(req, urlObj, 'portal:admin');
        const body = await readJsonBody(req);
        const jti = String(body.jti || '').trim();
        if (!jti) throw createError(400, 'VALIDATION_ERROR', 'jti is required');
        store.mutate((s) => {
          if (!Array.isArray(s.revokedJtis)) s.revokedJtis = [];
          if (!s.revokedJtis.includes(jti)) s.revokedJtis.push(jti);
          appendAudit(s, {
            action: 'PORTAL_TOKEN_JTI_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'portal_token',
            resourceId: jti,
            summary: `Revoked external portal session JTI ${jti}`,
            details: { jti },
          });
        });
        return sendJson(res, 200, { revoked: true, jti });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, urlObj, 'webhooks:read');
        const state = store.getState();
        return sendJson(res, 200, {
          webhooks: (state.webhooks || []).map(redactWebhookForList),
          deliveries: (state.webhookDeliveries || []).slice(0, 50),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, urlObj, 'webhooks:write');
        const body = await readJsonBody(req);
        const hook = store.mutate((s) => {
          const h = createWebhook(s, body, { allowLoopback: allowLoopbackWebhooks });
          appendAudit(s, {
            action: 'WEBHOOK_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook',
            resourceId: h.id,
            summary: `Registered BESSForge webhook "${h.name}" -> ${h.url}`,
            details: { events: h.events },
          });
          return h;
        });
        return sendJson(res, 201, { webhook: hook });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, urlObj, 'webhooks:write');
        const whId = decodeURIComponent(whRotateMatch[1]);
        const body = await readJsonBody(req);
        const graceSeconds = body.graceSeconds !== undefined ? Number(body.graceSeconds) : 86400;
        const hook = store.mutate((s) => {
          const h = rotateWebhookSecret(s, whId, graceSeconds);
          appendAudit(s, {
            action: 'WEBHOOK_SECRET_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook',
            resourceId: h.id,
            summary: `Rotated dual-secret HMAC signing key for webhook ${h.id}`,
            details: { previousSecretExpiresAt: h.previousSecretExpiresAt },
          });
          return h;
        });
        return sendJson(res, 200, { webhook: hook });
      }

      const whItemMatch = pathname.match(/^\/api\/webhooks\/([^/]+)$/);
      if (method === 'PATCH' && whItemMatch) {
        const actor = requireAuth(req, urlObj, 'webhooks:write');
        const whId = decodeURIComponent(whItemMatch[1]);
        const body = await readJsonBody(req);
        const hook = store.mutate((s) => {
          const h = updateWebhook(s, whId, body, { allowLoopback: allowLoopbackWebhooks });
          appendAudit(s, {
            action: 'WEBHOOK_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook',
            resourceId: h.id,
            summary: `Updated webhook ${h.id} (active=${h.active})`,
            details: { active: h.active, events: h.events },
          });
          return h;
        });
        return sendJson(res, 200, { webhook: redactWebhookForList(hook) });
      }

      if (method === 'DELETE' && whItemMatch) {
        const actor = requireAuth(req, urlObj, 'webhooks:write');
        const whId = decodeURIComponent(whItemMatch[1]);
        const removed = store.mutate((s) => {
          const h = deleteWebhook(s, whId);
          appendAudit(s, {
            action: 'WEBHOOK_DELETED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook',
            resourceId: h.id,
            summary: `Deleted webhook "${h.name}" (${h.id})`,
            details: { url: h.url },
          });
          return h;
        });
        return sendJson(res, 200, { deleted: true, webhookId: removed.id });
      }

      // Admin Operator API Key Management (ADMIN only)
      if (method === 'GET' && pathname === '/api/admin/api-keys') {
        requireAuth(req, urlObj, 'admin:keys');
        const keys = (store.getState().apiKeys || []).map((k) => ({
          id: k.id,
          name: k.name,
          role: k.role,
          regionScope: k.regionScope,
          active: Boolean(k.active),
          hasEsigPin: Boolean(k.esigPinHash),
          createdAt: k.createdAt || null,
          revokedAt: k.revokedAt || null,
        }));
        return sendJson(res, 200, { apiKeys: keys });
      }

      if (method === 'POST' && pathname === '/api/admin/api-keys') {
        const actor = requireAuth(req, urlObj, 'admin:keys');
        const body = await readJsonBody(req);
        const name = String(body.name || '').trim();
        if (!name) throw createError(400, 'VALIDATION_ERROR', 'Operator name is required');
        const role = String(body.role || '').trim().toUpperCase();
        if (!ROLE_PERMISSIONS[role]) {
          throw createError(400, 'INVALID_ROLE', `Unsupported role "${role}"`);
        }
        const regionScope = String(body.regionScope || 'ALL').trim().toUpperCase();
        if (regionScope !== 'ALL' && !BESS_REGIONS.includes(regionScope)) {
          throw createError(400, 'INVALID_REGION', `Unsupported regionScope "${regionScope}"`);
        }
        const rawKey = `bess_${crypto.randomBytes(18).toString('hex')}`;
        const esigPin = body.esigPin !== undefined && body.esigPin !== null && String(body.esigPin).trim() !== ''
          ? String(body.esigPin).trim()
          : null;
        if (esigPin && esigPin.length < 4) {
          throw createError(400, 'VALIDATION_ERROR', 'esigPin must be at least 4 characters');
        }
        const created = store.mutate((s) => {
          const rec = {
            id: randomId('usr'),
            name,
            role,
            regionScope,
            keyHash: sha256Hex(rawKey),
            esigPinHash: esigPin ? hashSecretPin(esigPin) : null,
            active: true,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          s.apiKeys.push(rec);
          appendAudit(s, {
            action: 'ADMIN_API_KEY_PROVISIONED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope,
            resourceType: 'api_key',
            resourceId: rec.id,
            summary: `Provisioned API key for ${rec.name} (${rec.role}, scope=${rec.regionScope})`,
            details: { role: rec.role, regionScope: rec.regionScope },
          });
          return rec;
        });
        return sendJson(res, 201, {
          apiKey: rawKey,
          operator: {
            id: created.id,
            name: created.name,
            role: created.role,
            regionScope: created.regionScope,
            active: created.active,
            hasEsigPin: Boolean(created.esigPinHash),
            createdAt: created.createdAt,
          },
        });
      }

      const adminKeyRevokeMatch = pathname.match(/^\/api\/admin\/api-keys\/([^/]+)\/revoke$/);
      if (method === 'POST' && adminKeyRevokeMatch) {
        const actor = requireAuth(req, urlObj, 'admin:keys');
        const keyId = decodeURIComponent(adminKeyRevokeMatch[1]);
        if (keyId === actor.id) {
          throw createError(409, 'CANNOT_REVOKE_SELF', 'Admin cannot self-revoke their currently active API key');
        }
        const targetExists = (store.getState().apiKeys || []).find((k) => k.id === keyId);
        if (!targetExists) throw createError(404, 'API_KEY_NOT_FOUND', `Operator key "${keyId}" not found`);
        const updated = store.mutate((s) => {
          const target = s.apiKeys.find((k) => k.id === keyId);
          target.active = false;
          target.revokedBy = actor.id;
          target.revokedAt = new Date().toISOString();
          appendAudit(s, {
            action: 'ADMIN_API_KEY_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.regionScope || 'ALL',
            resourceType: 'api_key',
            resourceId: target.id,
            summary: `Revoked operator API key ${target.id} (${target.name})`,
            details: { role: target.role },
          });
          return target;
        });
        return sendJson(res, 200, {
          revoked: true,
          operator: { id: updated.id, name: updated.name, role: updated.role, active: updated.active, revokedAt: updated.revokedAt },
        });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(req, urlObj, 'webhooks:write');
        const delId = decodeURIComponent(whReplayMatch[1]);
        const delivery = await replayDelivery(store.getState(), delId, {
          allowLoopback: allowLoopbackWebhooks,
        });
        store.mutate((s) => {
          appendAudit(s, {
            action: 'WEBHOOK_DELIVERY_REPLAYED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook_delivery',
            resourceId: delivery.id,
            summary: `Replayed webhook delivery ${delId} -> ${delivery.status}`,
            details: { originalDeliveryId: delId, status: delivery.status },
          });
        });
        return sendJson(res, 200, { delivery });
      }

      // Exports
      if (method === 'GET' && pathname === '/api/exports/sites.csv') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const siteId = urlObj.searchParams.get('siteId') || null;
        if (siteId) {
          const site = findSiteOr404(store.getState(), siteId);
          requireRegion(actor, site.bessRegion);
        }
        const buf = exportSitesCsv(store.getState(), actor, siteId);
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="bessforge-sites.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/bess-units.csv') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const siteId = urlObj.searchParams.get('siteId') || null;
        if (siteId) {
          const site = findSiteOr404(store.getState(), siteId);
          requireRegion(actor, site.bessRegion);
        }
        const buf = exportBessUnitsCsv(store.getState(), actor, siteId);
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="bessforge-units.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/firmware-interlocks.csv') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const siteId = urlObj.searchParams.get('siteId') || null;
        if (siteId) {
          const site = findSiteOr404(store.getState(), siteId);
          requireRegion(actor, site.bessRegion);
        }
        const buf = exportFirmwareInterlocksCsv(store.getState(), actor, siteId);
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="bessforge-firmware-interlocks.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const siteId = urlObj.searchParams.get('siteId') || null;
        if (siteId) {
          const site = findSiteOr404(store.getState(), siteId);
          requireRegion(actor, site.bessRegion);
        }
        const buf = exportIncidentsCsv(store.getState(), actor, siteId);
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="bessforge-incidents.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/dossier.json') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const siteId = urlObj.searchParams.get('siteId') || null;
        if (siteId) {
          const site = findSiteOr404(store.getState(), siteId);
          requireRegion(actor, site.bessRegion);
        }
        return sendJson(res, 200, buildRegulatoryDossierJson(store.getState(), actor, siteId));
      }
      if (method === 'GET' && pathname === '/api/exports/dossier.html') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const siteId = urlObj.searchParams.get('siteId') || null;
        if (siteId) {
          const site = findSiteOr404(store.getState(), siteId);
          requireRegion(actor, site.bessRegion);
        }
        const html = exportDossierHtml(store.getState(), actor, siteId);
        return sendBuffer(
          res,
          200,
          'text/html; charset=utf-8',
          Buffer.from(html, 'utf8'),
          {},
          { styleHash: DOSSIER_STYLE_CSP_HASH }
        );
      }

      // Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, urlObj, 'audit:read');
        const log = store.getState().auditLog || [];
        const scoped = log.filter((entry) => canAccessBessRegion(actor, entry.regionScope));
        return sendJson(res, 200, {
          integrity: verifyAuditChain(log),
          entries: scoped.slice(-100).reverse(),
        });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        requireAuth(req, urlObj, 'audit:read');
        return sendJson(res, 200, verifyAuditChain(store.getState().auditLog || []));
      }

      // Certificate Verification Helper Endpoint
      if (method === 'POST' && pathname === '/api/certificates/verify') {
        requireAuth(req, urlObj, 'overview:read');
        const body = await readJsonBody(req);
        const result = verifyCertificateWithJwks(body.token, body.prefix || null, getJwksDocument(store.getState()));
        return sendJson(res, result.valid ? 200 : 400, result);
      }

      if (pathname.startsWith('/api/')) {
        throw createError(404, 'ROUTE_NOT_FOUND', `API route ${method} ${pathname} not found`);
      }

      if (method === 'GET') {
        return serveStatic(req, res, rawUrl);
      }
      throw createError(405, 'METHOD_NOT_ALLOWED', `Method ${method} not allowed`);
    } catch (err) {
      metrics.errorsTotal += 1;
      const isUriErr = err instanceof URIError;
      const status = isUriErr ? 400 : err.status || 500;
      const payload = {
        error: isUriErr ? 'INVALID_URL_ENCODING' : err.code || 'INTERNAL_ERROR',
        message: err.message || 'Internal server error',
      };
      if (err.reasons) payload.reasons = err.reasons;
      if (err.retryAfterSeconds !== undefined) {
        payload.retryAfterSeconds = err.retryAfterSeconds;
        res.setHeader('Retry-After', String(err.retryAfterSeconds));
      }
      return sendJson(res, status, payload);
    }
  }

  const server = http.createServer(handleRequest);
  server.requestTimeout = 30000;
  server.headersTimeout = 15000;
  server.keepAliveTimeout = 5000;

  return {
    server,
    store,
    sseHub,
    listen(port = 4125, host = '127.0.0.1') {
      return new Promise((resolve) => {
        server.listen(port, host, () => {
          const addr = server.address();
          resolve({ port: addr.port, host: addr.address, url: `http://${addr.address}:${addr.port}` });
        });
      });
    },
    close() {
      return new Promise((resolve) => {
        sseHub.closeAll();
        if (typeof server.closeAllConnections === 'function') {
          server.closeAllConnections();
        }
        server.close(() => resolve());
      });
    },
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4125);
  const host = process.env.HOST || '127.0.0.1';
  const instance = createBessServer({
    dataFile: process.env.BESSFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'bessforge-state.json'),
    allowLoopbackWebhooks: process.env.BESSFORGE_ALLOW_LOOPBACK_WEBHOOKS === '1',
  });
  let shuttingDown = false;
  const shutdown = (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`BESSForge received ${signal}; closing connections gracefully...`);
    instance.close().then(() => process.exit(0));
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));

  instance.listen(port, host).then((info) => {
    console.log(`BESSForge listening on ${info.url} (NFPA 855 · UL 9540A · IEEE 1547-2018/1547.3)`);
  });
}

module.exports = { createBessServer };
