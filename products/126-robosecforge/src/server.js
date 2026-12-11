'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const { buildOpenApiSpec } = require('./openapi');
const {
  ROLE_PERMISSIONS,
  PORTAL_PIN_MAX_FAILURES,
  PORTAL_PIN_LOCKOUT_MS,
  assertNoPrototypePollution,
  sha256Hex,
  randomId,
  hashSecretPin,
  verifySecretPin,
  rotateSigningKey,
  getJwksDocument,
  signCertificate,
  signPortalToken,
  verifyPortalToken,
  checkPinLockout,
  recordPinFailure,
  clearPinFailures,
  verifyActorEsigReauth,
  appendAudit,
  verifyAuditChain,
  authenticateActor,
  hasPermission,
  canAccessRobotRegion,
  canManageApiKey,
} = require('./security');
const {
  ROBOT_DOMAINS,
  ROBOT_REGIONS,
  SAFETY_TIERS,
  ISO15066_BODY_LIMITS,
  MANDATORY_CONTROLS,
  NON_WAIVABLE_CODES,
  parseStrictFiniteNumber,
  validateRobotCellId,
  validateNotifiedBodyId,
  validateSafetyPlcId,
  evaluateSafetyAssetCompliance,
  evaluateRoboAuditCompliance,
  evaluateFirmwareReleaseCompliance,
  calculateRoboticsSafetyEnvelope,
  evaluateRoboIncidentDeadlines,
} = require('./robosec-engine');
const { evaluateCellGate, computePortfolioSummary } = require('./compliance-engine');
const {
  storeVaultDocument,
  sanitizeVaultMeta,
  decryptVaultDocument,
  rotateVaultKek,
  setVaultLegalHold,
  shredVaultDocument,
} = require('./vault-engine');
const {
  sanitizeWebhookMeta,
  createWebhook,
  rotateWebhookSecret,
  emitWebhookEvent,
  replayDelivery,
} = require('./webhook-engine');
const {
  DOSSIER_STYLE_SHA256,
  exportCellsCsv,
  exportSafetyAssetsCsv,
  exportFirmwareReleasesCsv,
  exportIncidentsCsv,
  buildRegulatoryDossierJson,
  buildRegulatoryDossierHtml,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const APP_VERSION = '1.2.0';

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};

const CORS_PUBLIC_PATHS = new Set([
  '/api/widget/posture',
  '/widget.js',
  '/.well-known/jwks.json',
  '/api/openapi.json',
]);

function setSecurityHeaders(res, allowCors = false, extraStyleSrc = null) {
  const styleSrc = extraStyleSrc ? `'self' ${extraStyleSrc}` : "'self'";
  res.setHeader(
    'Content-Security-Policy',
    `default-src 'self'; script-src 'self'; style-src ${styleSrc}; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'`
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  if (allowCors) {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Accept');
  }
}

function parseOptionalStrictNumber(val, defaultVal, fieldName) {
  if (val === undefined) return defaultVal;
  const parsed = parseStrictFiniteNumber(val);
  if (parsed === null) {
    const err = new Error(`Field "${fieldName}" must be a finite number`);
    err.status = 400;
    err.code = 'INVALID_NUMERIC_PARAMETER';
    throw err;
  }
  return parsed;
}

function parseStrictBoolean(val, defaultVal = false) {
  if (val === undefined) return defaultVal;
  if (typeof val === 'boolean') return val;
  if (typeof val === 'string') {
    const lower = val.trim().toLowerCase();
    if (lower === 'true' || lower === '1') return true;
    if (lower === 'false' || lower === '0' || lower === '') return false;
  }
  return Boolean(val);
}

function sanitizeHostHeader(rawHost) {
  const val = String(rawHost || '').trim();
  if (/^[a-zA-Z0-9.-]+(:\d{1,5})?$/.test(val) || /^\[[0-9a-fA-F:]+\](:\d{1,5})?$/.test(val)) {
    return val;
  }
  return '127.0.0.1:4126';
}

function sendJson(res, status, payload, extraHeaders = {}, allowCors = false) {
  setSecurityHeaders(res, allowCors);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', ...extraHeaders });
  res.end(JSON.stringify(payload));
}

function sendError(res, status, code, message, extra = {}, extraHeaders = {}) {
  sendJson(res, status, { error: code, message, ...extra }, extraHeaders);
}

function readBody(req, limitBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let tooLarge = false;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > limitBytes) {
        tooLarge = true;
        chunks.length = 0;
        return;
      }
      if (!tooLarge) chunks.push(chunk);
    });
    req.on('end', () => {
      if (tooLarge) {
        const err = new Error(`Request payload exceeds ${limitBytes} byte limit`);
        err.status = 413;
        err.code = 'PAYLOAD_TOO_LARGE';
        return reject(err);
      }
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw.trim()) return resolve({});
      try {
        const parsed = JSON.parse(raw);
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
          const objErr = new Error('JSON request body must be a JSON object');
          objErr.status = 400;
          objErr.code = 'INVALID_JSON_OBJECT';
          return reject(objErr);
        }
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED' || err.code === 'INVALID_JSON_OBJECT') return reject(err);
        const parseErr = new Error('Invalid JSON request body');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

function createApp(options = {}) {
  const dataFile = options.dataFile || null;
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const webhookDnsLookup = options.webhookDnsLookup || null;
  const bodyLimitBytes = Number.isFinite(Number(options.bodyLimitBytes))
    ? Number(options.bodyLimitBytes)
    : 1024 * 1024;
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();
  const esigLockouts = new Map();
  const portalPinLockouts = new Map();
  const startedAtMs = Date.now();

  function requireAuth(req, res, permission, allowQueryApiKey = false) {
    const state = store.getState();
    const urlObj = new URL(req.url, 'http://localhost');
    const apiKey =
      req.headers['x-api-key'] ||
      (req.headers.authorization && req.headers.authorization.replace(/^Bearer\s+/i, '')) ||
      (allowQueryApiKey ? urlObj.searchParams.get('apiKey') : '') ||
      '';
    const actor = authenticateActor(state, apiKey);
    if (!actor) {
      sendError(res, 401, 'UNAUTHORIZED', 'Valid X-API-Key header required');
      return null;
    }
    if (permission && !hasPermission(actor, permission)) {
      sendError(res, 403, 'FORBIDDEN_ROLE', `Role ${actor.role} lacks permission ${permission}`);
      return null;
    }
    return actor;
  }

  function requireRegion(res, actor, robotRegion) {
    if (!canAccessRobotRegion(actor, robotRegion)) {
      sendError(
        res,
        403,
        'REGION_SCOPE_FORBIDDEN',
        `Actor scope ${actor.regionScope} cannot access region ${robotRegion}`
      );
      return false;
    }
    return true;
  }

  function requireDualControl(res, actor, creatorId, label) {
    if (creatorId && creatorId === actor.id) {
      sendError(
        res,
        409,
        'SOD_DUAL_CONTROL_VIOLATION',
        `Dual-control Separation of Duties: creator "${creatorId}" cannot self-approve ${label}`
      );
      return false;
    }
    return true;
  }

  function webhookOptions(withTransactionalRecorder = false) {
    const opts = { allowLoopback: allowLoopbackWebhooks };
    if (webhookDnsLookup) opts.dnsLookup = webhookDnsLookup;
    if (withTransactionalRecorder) {
      opts.recordDelivery = (delivery) => {
        store.mutate((s) => {
          if (!Array.isArray(s.webhookDeliveries)) s.webhookDeliveries = [];
          s.webhookDeliveries.unshift(delivery);
          s.webhookDeliveries = s.webhookDeliveries.slice(0, 200);
        });
      };
    }
    return opts;
  }

  async function notifyEvent(eventName, payload, regionScope = 'ALL') {
    sseHub.broadcast(eventName, payload, regionScope);
    await emitWebhookEvent(store.getState(), eventName, payload, webhookOptions(true));
  }

  const server = http.createServer(async (req, res) => {
    try {
      const rawUrl = req.url || '/';
      const rawPathOnly = rawUrl.split('?')[0];
      if (
        rawPathOnly.includes('..') ||
        /%2e%2e/i.test(rawPathOnly) ||
        rawPathOnly.includes('\\') ||
        /%5c/i.test(rawPathOnly)
      ) {
        return sendError(res, 403, 'FORBIDDEN_PATH', 'Path traversal blocked');
      }

      const urlObj = new URL(rawUrl, 'http://localhost');
      let pathname;
      try {
        pathname = decodeURIComponent(urlObj.pathname);
      } catch {
        return sendError(res, 400, 'INVALID_URI', 'Malformed percent-encoding in request path');
      }
      if (pathname.includes('..') || pathname.includes('\\') || pathname.includes('\0')) {
        return sendError(res, 403, 'FORBIDDEN_PATH', 'Path traversal blocked');
      }

      const method = req.method.toUpperCase();
      const state = store.getState();

      // CORS Preflight for public cross-origin endpoints (Widget, JWKS, OpenAPI)
      if (method === 'OPTIONS' && CORS_PUBLIC_PATHS.has(pathname)) {
        setSecurityHeaders(res, true);
        res.writeHead(204);
        res.end();
        return;
      }

      // Public endpoints: Health, Kubernetes Probes (/livez, /readyz), JWKS, OpenAPI 3.1, Metrics, Widget
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          ok: true,
          product: 'RoboSecForge',
          version: APP_VERSION,
          regulation: 'EU 2023/1230 & ISO 10218-1/2:2025',
          ts: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/livez') {
        return sendJson(res, 200, {
          alive: true,
          product: 'RoboSecForge',
          version: APP_VERSION,
          uptimeSec: Math.floor((Date.now() - startedAtMs) / 1000),
          ts: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/readyz') {
        const auditCheck = verifyAuditChain(state.auditLog || []);
        const ready = Boolean(state && Array.isArray(state.cells) && auditCheck.valid);
        return sendJson(res, ready ? 200 : 503, {
          ready,
          product: 'RoboSecForge',
          version: APP_VERSION,
          cells: Array.isArray(state.cells) ? state.cells.length : 0,
          auditChainValid: auditCheck.valid,
          auditEntries: auditCheck.count,
          ts: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwksDocument(state), {}, true);
      }

      if (method === 'GET' && pathname === '/api/openapi.json') {
        const hostHdr = sanitizeHostHeader(req.headers.host);
        return sendJson(res, 200, buildOpenApiSpec(`http://${hostHdr}`), {}, true);
      }

      if (method === 'GET' && pathname === '/metrics') {
        const summary = computePortfolioSummary(state, 'ALL');
        setSecurityHeaders(res);
        res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8' });
        res.end(
          [
            '# HELP robosecforge_cells_total Total registered industrial robot cells and AMR fleets',
            '# TYPE robosecforge_cells_total gauge',
            `robosecforge_cells_total ${summary.totalCells}`,
            '# HELP robosecforge_cells_passed Compliant robot cells passing EU 2023/1230 gate',
            '# TYPE robosecforge_cells_passed gauge',
            `robosecforge_cells_passed ${summary.passedCells}`,
            '# HELP robosecforge_open_blockers_total Total open EU 2023/1230 & ISO 10218 gate blockers',
            '# TYPE robosecforge_open_blockers_total gauge',
            `robosecforge_open_blockers_total ${summary.totalBlockers}`,
            '# HELP robosecforge_open_incidents_total Total open safety-cyber incidents',
            '# TYPE robosecforge_open_incidents_total gauge',
            `robosecforge_open_incidents_total ${summary.openIncidentCount}`,
            '# HELP robosecforge_global_freeze Global plant commissioning freeze active (1=frozen)',
            '# TYPE robosecforge_global_freeze gauge',
            `robosecforge_global_freeze ${summary.globalFreeze ? 1 : 0}`,
          ].join('\n') + '\n'
        );
        return;
      }

      if (method === 'GET' && pathname === '/api/widget/posture') {
        const summary = computePortfolioSummary(state, 'ALL');
        return sendJson(
          res,
          200,
          {
            product: 'RoboSecForge',
            version: APP_VERSION,
            standard: 'EU 2023/1230 + ISO 10218-1/2:2025',
            passedCells: summary.passedCells,
            totalCells: summary.totalCells,
            totalBlockers: summary.totalBlockers,
            globalFreeze: summary.globalFreeze,
            generatedAt: summary.generatedAt,
          },
          {},
          true
        );
      }

      // Public Validator Helpers
      if (method === 'GET' && pathname === '/api/validators/cell-id') {
        const val = urlObj.searchParams.get('value') || '';
        const result = validateRobotCellId(val);
        return sendJson(res, result.valid ? 200 : 400, result);
      }
      if (method === 'GET' && pathname === '/api/validators/notified-body') {
        const val = urlObj.searchParams.get('value') || '';
        const result = validateNotifiedBodyId(val);
        return sendJson(res, result.valid ? 200 : 400, result);
      }
      if (method === 'GET' && pathname === '/api/validators/safety-plc') {
        const val = urlObj.searchParams.get('value') || '';
        const result = validateSafetyPlcId(val);
        return sendJson(res, result.valid ? 200 : 400, result);
      }

      // ISO/TS 15066 (SSM + PFL) & ISO 13855 / ISO 13849-1 Engineering Calculator
      if (method === 'POST' && pathname === '/api/engineering/safety-envelope') {
        const actor = requireAuth(req, res, 'overview:read');
        if (!actor) return;
        const body = await readBody(req, bodyLimitBytes);
        const result = calculateRoboticsSafetyEnvelope(body);
        return sendJson(res, 200, result);
      }

      // External Zero-Leakage Notified-Body / Integrator / OEM Portal Auth & Routes
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readBody(req, bodyLimitBytes);
        const code = String(body.inviteCode || '').trim();
        const invite = (state.portalInvites || []).find(
          (i) => i.code === code && i.status === 'ACTIVE'
        );
        if (!invite) {
          return sendError(res, 401, 'INVALID_PORTAL_CREDENTIALS', 'Invalid or revoked portal invite code');
        }
        if (invite.expiresAt && new Date(invite.expiresAt).getTime() < Date.now()) {
          return sendError(res, 401, 'INVITE_EXPIRED', 'Portal invite has expired');
        }
        checkPinLockout(
          portalPinLockouts,
          invite.id,
          PORTAL_PIN_MAX_FAILURES,
          PORTAL_PIN_LOCKOUT_MS,
          'PORTAL_PIN_LOCKED',
          `Portal invite "${invite.code}"`
        );
        if (!verifySecretPin(body.pin, invite.pinHash)) {
          const rec = recordPinFailure(
            portalPinLockouts,
            invite.id,
            PORTAL_PIN_MAX_FAILURES,
            PORTAL_PIN_LOCKOUT_MS
          );
          if (rec && rec.lockedUntil && rec.lockedUntil > Date.now()) {
            const retryAfterSec = Math.max(1, Math.ceil((rec.lockedUntil - Date.now()) / 1000));
            return sendError(
              res,
              429,
              'PORTAL_PIN_LOCKED',
              `Portal invite "${invite.code}" locked after ${PORTAL_PIN_MAX_FAILURES} consecutive failed PIN attempts`,
              { retryAfterSec },
              { 'Retry-After': String(retryAfterSec) }
            );
          }
          return sendError(res, 401, 'INVALID_PORTAL_CREDENTIALS', 'Invalid portal PIN');
        }
        clearPinFailures(portalPinLockouts, invite.id);
        const signed = signPortalToken(state, {
          inviteId: invite.id,
          cellId: invite.cellId,
          partnerName: invite.partnerName,
          partnerRole: invite.partnerRole,
        });
        store.mutate((s) => {
          appendAudit(s, {
            action: 'PORTAL_SESSION_ISSUED',
            actorId: invite.id,
            actorRole: 'EXTERNAL_PORTAL',
            resourceType: 'portal',
            resourceId: invite.cellId,
            summary: `Portal session issued to ${invite.partnerName} (${invite.partnerRole})`,
            details: { jti: signed.payload.jti },
          });
        });
        return sendJson(res, 200, {
          token: signed.token,
          jti: signed.payload.jti,
          expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
          cellId: invite.cellId,
          partnerName: invite.partnerName,
          partnerRole: invite.partnerRole,
        });
      }

      if (method === 'GET' && pathname === '/api/portal/summary') {
        const token =
          (req.headers.authorization && req.headers.authorization.replace(/^Bearer\s+/i, '')) ||
          req.headers['x-portal-token'] ||
          '';
        const verified = verifyPortalToken(state, token);
        if (!verified.valid) {
          return sendError(res, 401, 'PORTAL_AUTH_FAILED', verified.reason);
        }
        const cell = (state.cells || []).find((c) => c.id === verified.payload.cellId);
        if (!cell) return sendError(res, 404, 'CELL_NOT_FOUND', 'Scoped robot cell not found');
        const gate = evaluateCellGate(state, cell.id);
        return sendJson(res, 200, {
          partnerName: verified.payload.partnerName,
          partnerRole: verified.payload.partnerRole,
          cell: {
            id: cell.id,
            name: cell.name,
            robotCellCode: cell.robotCellCode,
            notifiedBodyId: cell.notifiedBodyId,
            robotRegion: cell.robotRegion,
            robotDomain: cell.robotDomain,
            safetyTier: cell.safetyTier,
            status: cell.status,
            ceDocCertToken: cell.ceDocCertToken || null,
          },
          gate: {
            status: gate.status,
            controlsPassed: gate.controlsPassed,
            controlsTotal: gate.controlsTotal,
            compliancePct: gate.compliancePct,
            blockerCount: gate.blockerCount,
          },
          safetyAssets: (state.safetyAssets || [])
            .filter((a) => a.cellId === cell.id)
            .map((a) => ({
              id: a.id,
              safetyPlcId: a.safetyPlcId,
              name: a.name,
              performanceLevel: a.performanceLevel,
              silLevel: a.silLevel,
              safetyFieldbusProtocol: a.safetyFieldbusProtocol,
              stoSlsAirGapped: a.stoSlsAirGapped,
              status: a.status,
            })),
          vendors: (state.vendors || [])
            .filter((v) => v.cellId === cell.id)
            .map((v) => ({
              id: v.id,
              name: v.name,
              category: v.category,
              notifiedBodyId: v.notifiedBodyId,
              status: v.status,
            })),
        });
      }

      if (method === 'POST' && pathname === '/api/portal/vendor-submission') {
        const token =
          (req.headers.authorization && req.headers.authorization.replace(/^Bearer\s+/i, '')) ||
          req.headers['x-portal-token'] ||
          '';
        const verified = verifyPortalToken(state, token);
        if (!verified.valid) {
          return sendError(res, 401, 'PORTAL_AUTH_FAILED', verified.reason);
        }
        const body = await readBody(req, bodyLimitBytes);
        const cell = (state.cells || []).find((c) => c.id === verified.payload.cellId);
        if (!cell) return sendError(res, 404, 'CELL_NOT_FOUND', 'Scoped robot cell not found');

        const nbVal = body.notifiedBodyId ? validateNotifiedBodyId(body.notifiedBodyId) : null;
        if (nbVal && !nbVal.valid) {
          return sendError(res, 400, 'INVALID_NOTIFIED_BODY_ID', nbVal.reason);
        }

        const vendor = store.mutate((s) => {
          const rec = {
            id: randomId('vnd'),
            cellId: cell.id,
            robotRegion: cell.robotRegion,
            name: String(body.name || verified.payload.partnerName).trim(),
            category: String(body.category || 'SYSTEM_INTEGRATOR').toUpperCase(),
            notifiedBodyId: nbVal ? nbVal.value : cell.notifiedBodyId,
            iec62443Certified: Boolean(body.iec62443Certified),
            sbomDelivered: Boolean(body.sbomDelivered),
            attestationNotes: String(body.attestationNotes || '').trim(),
            status: 'PENDING',
            submittedViaPortal: true,
            createdBy: `portal:${verified.payload.inviteId}`,
            approvedBy: null,
            approvedAt: null,
            createdAt: new Date().toISOString(),
          };
          s.vendors.push(rec);
          appendAudit(s, {
            action: 'PORTAL_VENDOR_SUBMITTED',
            actorId: verified.payload.inviteId,
            actorRole: 'EXTERNAL_PORTAL',
            regionScope: cell.robotRegion,
            resourceType: 'vendor',
            resourceId: rec.id,
            summary: `External partner "${rec.name}" submitted OEM/Integrator packet (commissioning gate paused until RBVN1 approval)`,
          });
          return rec;
        });

        await notifyEvent('vendor.portal_submitted', { cellId: cell.id, vendorId: vendor.id }, cell.robotRegion);
        return sendJson(res, 201, { vendor, gate: evaluateCellGate(store.getState(), cell.id) });
      }

      // Live SSE Events Stream (the sole endpoint permitting ?apiKey= for EventSource compatibility)
      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, res, 'overview:read', true);
        if (!actor) return;
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, actor);
        return;
      }

      // Overview & Metadata
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, res, 'overview:read');
        if (!actor) return;
        const summary = computePortfolioSummary(state, actor.regionScope);
        return sendJson(res, 200, {
          actor: { id: actor.id, name: actor.name, role: actor.role, regionScope: actor.regionScope },
          summary,
          metadata: {
            version: APP_VERSION,
            domains: ROBOT_DOMAINS,
            regions: ROBOT_REGIONS,
            safetyTiers: SAFETY_TIERS,
            bodyRegions: Object.keys(ISO15066_BODY_LIMITS),
            mandatoryControls: MANDATORY_CONTROLS,
          },
        });
      }

      // Admin API Key Lifecycle Management
      if (method === 'GET' && pathname === '/api/admin/api-keys') {
        const actor = requireAuth(req, res, 'keys:admin');
        if (!actor) return;
        const keys = (state.apiKeys || []).map((k) => ({
          id: k.id,
          name: k.name,
          role: k.role,
          regionScope: k.regionScope,
          hasEsigPin: Boolean(k.esigPinHash),
          active: Boolean(k.active),
          createdAt: k.createdAt || state.createdAt,
          revokedAt: k.revokedAt || null,
        }));
        return sendJson(res, 200, { apiKeys: keys });
      }

      if (method === 'POST' && pathname === '/api/admin/api-keys') {
        const actor = requireAuth(req, res, 'keys:admin');
        if (!actor) return;
        const body = await readBody(req, bodyLimitBytes);
        const name = String(body.name || '').trim();
        if (!name) return sendError(res, 400, 'MISSING_NAME', 'Operator name is required');
        const role = String(body.role || 'AUDITOR').trim().toUpperCase();
        if (!ROLE_PERMISSIONS[role]) {
          return sendError(res, 400, 'INVALID_ROLE', `Unsupported RBAC role "${role}"`);
        }
        const regionScope = String(body.regionScope || 'ALL').trim().toUpperCase();
        if (regionScope !== 'ALL' && !ROBOT_REGIONS.includes(regionScope)) {
          return sendError(res, 400, 'INVALID_ROBOT_REGION', `Unsupported regionScope "${regionScope}"`);
        }
        const permCheck = canManageApiKey(actor, role, regionScope);
        if (!permCheck.allowed) {
          return sendError(res, 403, 'PRIVILEGE_ESCALATION_BLOCKED', permCheck.reason);
        }
        const rawEsigPin = body.esigPin ? String(body.esigPin).trim() : '';
        if (rawEsigPin && rawEsigPin.length < 6) {
          return sendError(res, 400, 'WEAK_ESIG_PIN', 'e-Signature PIN must be at least 6 characters');
        }

        const rawKey = `rbf_live_${crypto.randomBytes(18).toString('hex')}`;
        const created = store.mutate((s) => {
          const rec = {
            id: randomId('usr'),
            name,
            role,
            regionScope,
            keyHash: sha256Hex(rawKey),
            esigPinHash: rawEsigPin ? hashSecretPin(rawEsigPin) : null,
            active: true,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
            revokedAt: null,
          };
          s.apiKeys.push(rec);
          appendAudit(s, {
            action: 'API_KEY_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'api_key',
            resourceId: rec.id,
            summary: `Issued API key identity "${rec.name}" (${rec.role}, scope=${rec.regionScope})`,
          });
          return rec;
        });

        return sendJson(res, 201, {
          apiKey: rawKey,
          identity: {
            id: created.id,
            name: created.name,
            role: created.role,
            regionScope: created.regionScope,
            hasEsigPin: Boolean(created.esigPinHash),
            active: created.active,
            createdAt: created.createdAt,
          },
        });
      }

      const revokeKeyMatch = pathname.match(/^\/api\/admin\/api-keys\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokeKeyMatch) {
        const actor = requireAuth(req, res, 'keys:admin');
        if (!actor) return;
        const keyId = revokeKeyMatch[1];
        if (keyId === actor.id) {
          return sendError(res, 409, 'CANNOT_SELF_REVOKE', 'Operator cannot revoke their own currently active API key');
        }
        const existing = (state.apiKeys || []).find((k) => k.id === keyId);
        if (!existing) return sendError(res, 404, 'API_KEY_NOT_FOUND', `API key identity "${keyId}" not found`);
        const permCheck = canManageApiKey(actor, existing.role, existing.regionScope);
        if (!permCheck.allowed) {
          return sendError(res, 403, 'PRIVILEGE_ESCALATION_BLOCKED', permCheck.reason);
        }

        const revoked = store.mutate((s) => {
          const target = s.apiKeys.find((k) => k.id === keyId);
          target.active = false;
          target.revokedAt = new Date().toISOString();
          target.revokedBy = actor.id;
          appendAudit(s, {
            action: 'API_KEY_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'api_key',
            resourceId: target.id,
            summary: `Revoked API key identity "${target.name}" (${target.role})`,
          });
          return target;
        });

        return sendJson(res, 200, {
          revoked: true,
          identity: {
            id: revoked.id,
            name: revoked.name,
            role: revoked.role,
            active: revoked.active,
            revokedAt: revoked.revokedAt,
          },
        });
      }

      // Robot Cells & AMR Fleets CRUD + Certification
      if (method === 'GET' && pathname === '/api/cells') {
        const actor = requireAuth(req, res, 'cells:read');
        if (!actor) return;
        const cells = (state.cells || [])
          .filter((c) => canAccessRobotRegion(actor, c.robotRegion))
          .map((c) => ({ ...c, gate: evaluateCellGate(state, c.id) }));
        return sendJson(res, 200, { cells });
      }

      if (method === 'POST' && pathname === '/api/cells') {
        const actor = requireAuth(req, res, 'cells:write');
        if (!actor) return;
        const body = await readBody(req, bodyLimitBytes);
        const robotRegion = String(body.robotRegion || 'EU_MACHINERY_2023_1230').toUpperCase();
        if (!ROBOT_REGIONS.includes(robotRegion)) {
          return sendError(res, 400, 'INVALID_ROBOT_REGION', `Unsupported region "${robotRegion}"`);
        }
        if (!requireRegion(res, actor, robotRegion)) return;

        const robotDomain = String(body.robotDomain || 'COLLABORATIVE_COBOT_ASSEMBLY').toUpperCase();
        if (!ROBOT_DOMAINS.includes(robotDomain)) {
          return sendError(res, 400, 'INVALID_ROBOT_DOMAIN', `Unsupported domain "${robotDomain}"`);
        }
        const safetyTier = String(body.safetyTier || 'PL_D_SIL_2').toUpperCase();
        if (!SAFETY_TIERS.includes(safetyTier)) {
          return sendError(res, 400, 'INVALID_SAFETY_TIER', `Unsupported safetyTier "${safetyTier}"`);
        }
        const codeCheck = validateRobotCellId(body.robotCellCode);
        if (!codeCheck.valid) {
          return sendError(res, 400, 'INVALID_ROBOT_CELL_ID', codeCheck.reason);
        }
        const nbCheck = validateNotifiedBodyId(body.notifiedBodyId);
        if (!nbCheck.valid) {
          return sendError(res, 400, 'INVALID_NOTIFIED_BODY_ID', nbCheck.reason);
        }
        if (!body.name || !String(body.name).trim()) {
          return sendError(res, 400, 'MISSING_CELL_NAME', 'Cell / AMR fleet name is required');
        }

        const revUsd =
          body.annualMachineryRevenueUsd !== undefined
            ? parseStrictFiniteNumber(body.annualMachineryRevenueUsd)
            : 18000000;
        const downtimeUsd =
          body.hourlyLineDowntimeUsd !== undefined
            ? parseStrictFiniteNumber(body.hourlyLineDowntimeUsd)
            : 45000;
        if (revUsd === null || revUsd < 0 || downtimeUsd === null || downtimeUsd < 0) {
          return sendError(
            res,
            400,
            'INVALID_FINANCIAL_PARAMETER',
            'annualMachineryRevenueUsd and hourlyLineDowntimeUsd must be non-negative finite numbers'
          );
        }

        const cell = store.mutate((s) => {
          const now = new Date().toISOString();
          const rec = {
            id: randomId('cell'),
            name: String(body.name).trim(),
            robotCellCode: codeCheck.value,
            notifiedBodyId: nbCheck.value,
            robotRegion,
            robotDomain,
            safetyTier,
            plantLocation: String(body.plantLocation || 'Unspecified Plant').trim(),
            annualMachineryRevenueUsd: revUsd,
            hourlyLineDowntimeUsd: downtimeUsd,
            status: 'DRAFT',
            createdBy: actor.id,
            certifiedBy: null,
            certifiedAt: null,
            createdAt: now,
          };
          s.cells.push(rec);
          for (const def of MANDATORY_CONTROLS) {
            s.controls.push({
              id: `ctrl_${rec.id}_${def.code}`,
              cellId: rec.id,
              robotRegion,
              code: def.code,
              pillar: def.pillar,
              title: def.title,
              clause: def.clause,
              nonWaivable: def.nonWaivable,
              status: 'PENDING',
              evidenceRef: '',
              updatedBy: actor.id,
              updatedAt: now,
            });
          }
          appendAudit(s, {
            action: 'CELL_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: robotRegion,
            resourceType: 'cell',
            resourceId: rec.id,
            summary: `Registered robot cell "${rec.name}" (${rec.robotCellCode})`,
          });
          return rec;
        });

        await notifyEvent('cell.created', { cellId: cell.id, robotCellCode: cell.robotCellCode }, cell.robotRegion);
        return sendJson(res, 201, { cell, gate: evaluateCellGate(store.getState(), cell.id) });
      }

      const cellCertMatch = pathname.match(/^\/api\/cells\/([^/]+)\/certify$/);
      if (method === 'POST' && cellCertMatch) {
        const actor = requireAuth(req, res, 'cells:certify');
        if (!actor) return;
        const cellId = cellCertMatch[1];
        const cell = (state.cells || []).find((c) => c.id === cellId);
        if (!cell) return sendError(res, 404, 'CELL_NOT_FOUND', `Cell "${cellId}" not found`);
        if (!requireRegion(res, actor, cell.robotRegion)) return;
        if (!requireDualControl(res, actor, cell.createdBy, 'EU 2023/1230 CE-DoC cell certification')) return;

        const body = await readBody(req, bodyLimitBytes);
        const esig = verifyActorEsigReauth(
          actor,
          body.esigPin,
          body.signatureMeaning,
          ['EU_MACHINERY_CE_DOC_CERTIFIED'],
          esigLockouts
        );

        const updated = store.mutate((s) => {
          const target = s.cells.find((c) => c.id === cellId);
          if (!target) {
            const err = new Error(`Cell "${cellId}" not found`);
            err.status = 404;
            err.code = 'CELL_NOT_FOUND';
            throw err;
          }
          if (target.status === 'CERTIFIED') {
            const err = new Error(`Cell "${cellId}" is already CERTIFIED and immutable`);
            err.status = 409;
            err.code = 'ALREADY_FINALIZED';
            throw err;
          }
          const now = new Date().toISOString();
          target.status = 'CERTIFIED';
          target.certifiedBy = actor.id;
          target.certifiedAt = now;
          target.esig = esig;
          const cert = signCertificate(s, 'RBCE1', {
            cellId: target.id,
            robotCellCode: target.robotCellCode,
            notifiedBodyId: target.notifiedBodyId,
            safetyTier: target.safetyTier,
            certifiedBy: actor.id,
            signatureMeaning: esig.signatureMeaning,
            certifiedAt: now,
          });
          target.ceDocCertToken = cert.token;
          target.ceDocCertKid = cert.kid;
          appendAudit(s, {
            action: 'CELL_CE_DOC_CERTIFIED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.robotRegion,
            resourceType: 'cell',
            resourceId: target.id,
            summary: `Certified CE-DoC for "${target.name}" with Ed25519 RBCE1`,
            details: { kid: cert.kid, signatureMeaning: esig.signatureMeaning },
          });
          return target;
        });

        await notifyEvent('cell.certified', { cellId: updated.id, certKid: updated.ceDocCertKid }, updated.robotRegion);
        return sendJson(res, 200, {
          cell: updated,
          certificate: updated.ceDocCertToken,
          gate: evaluateCellGate(store.getState(), updated.id),
        });
      }

      const cellGateMatch = pathname.match(/^\/api\/cells\/([^/]+)\/gate$/);
      if (method === 'GET' && cellGateMatch) {
        const actor = requireAuth(req, res, 'cells:read');
        if (!actor) return;
        const cellId = cellGateMatch[1];
        const cell = (state.cells || []).find((c) => c.id === cellId);
        if (!cell) return sendError(res, 404, 'CELL_NOT_FOUND', `Cell "${cellId}" not found`);
        if (!requireRegion(res, actor, cell.robotRegion)) return;
        const gate = evaluateCellGate(state, cellId);
        return sendJson(res, gate.httpStatus, gate);
      }

      // Controls Matrix
      if (method === 'GET' && pathname === '/api/controls') {
        const actor = requireAuth(req, res, 'controls:read');
        if (!actor) return;
        const cellId = urlObj.searchParams.get('cellId');
        const controls = (state.controls || []).filter(
          (c) => (!cellId || c.cellId === cellId) && canAccessRobotRegion(actor, c.robotRegion)
        );
        return sendJson(res, 200, { controls });
      }

      const controlPatchMatch = pathname.match(/^\/api\/controls\/([^/]+)$/);
      if (method === 'PATCH' && controlPatchMatch) {
        const actor = requireAuth(req, res, 'controls:write');
        if (!actor) return;
        const ctrlId = controlPatchMatch[1];
        const existing = (state.controls || []).find((c) => c.id === ctrlId);
        if (!existing) return sendError(res, 404, 'CONTROL_NOT_FOUND', `Control "${ctrlId}" not found`);
        if (!requireRegion(res, actor, existing.robotRegion)) return;

        const body = await readBody(req, bodyLimitBytes);
        const status = String(body.status || existing.status).toUpperCase();
        if (!['PENDING', 'IN_PROGRESS', 'IMPLEMENTED', 'FAILED'].includes(status)) {
          return sendError(res, 400, 'INVALID_CONTROL_STATUS', `Unsupported control status "${status}"`);
        }

        const updated = store.mutate((s) => {
          const rec = s.controls.find((c) => c.id === ctrlId);
          rec.status = status;
          if (body.evidenceRef !== undefined) rec.evidenceRef = String(body.evidenceRef).trim();
          rec.updatedBy = actor.id;
          rec.updatedAt = new Date().toISOString();
          appendAudit(s, {
            action: 'CONTROL_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: rec.robotRegion,
            resourceType: 'control',
            resourceId: rec.id,
            summary: `Updated control ${rec.code} on ${rec.cellId} -> ${rec.status}`,
          });
          return rec;
        });

        await notifyEvent('control.updated', { controlId: updated.id, status: updated.status }, updated.robotRegion);
        return sendJson(res, 200, { control: updated, gate: evaluateCellGate(store.getState(), updated.cellId) });
      }

      // Safety-PLC & Robot Controller Assets
      if (method === 'GET' && pathname === '/api/safety-assets') {
        const actor = requireAuth(req, res, 'safety_assets:read');
        if (!actor) return;
        const cellId = urlObj.searchParams.get('cellId');
        const safetyAssets = (state.safetyAssets || [])
          .filter((a) => (!cellId || a.cellId === cellId) && canAccessRobotRegion(actor, a.robotRegion))
          .map((a) => {
            const cell = (state.cells || []).find((c) => c.id === a.cellId);
            return { ...a, compliance: evaluateSafetyAssetCompliance(a, cell) };
          });
        return sendJson(res, 200, { safetyAssets });
      }

      if (method === 'POST' && pathname === '/api/safety-assets') {
        const actor = requireAuth(req, res, 'safety_assets:write');
        if (!actor) return;
        const body = await readBody(req, bodyLimitBytes);
        const cell = (state.cells || []).find((c) => c.id === body.cellId);
        if (!cell) return sendError(res, 404, 'CELL_NOT_FOUND', `Cell "${body.cellId}" not found`);
        if (!requireRegion(res, actor, cell.robotRegion)) return;

        const plcCheck = validateSafetyPlcId(body.safetyPlcId);
        if (!plcCheck.valid) {
          return sendError(res, 400, 'INVALID_SAFETY_PLC_ID', plcCheck.reason);
        }

        const silLevel = parseOptionalStrictNumber(body.silLevel, 2, 'silLevel');
        const interventionLogRetentionYears = parseOptionalStrictNumber(
          body.interventionLogRetentionYears,
          5,
          'interventionLogRetentionYears'
        );
        const iec62443SlAchieved = parseOptionalStrictNumber(body.iec62443SlAchieved, 2, 'iec62443SlAchieved');
        const unpatchedCriticalCveCount = parseOptionalStrictNumber(
          body.unpatchedCriticalCveCount,
          0,
          'unpatchedCriticalCveCount'
        );

        const asset = store.mutate((s) => {
          const rec = {
            id: randomId('splc'),
            cellId: cell.id,
            robotRegion: cell.robotRegion,
            safetyTier: cell.safetyTier,
            safetyPlcId: plcCheck.value,
            name: String(body.name || plcCheck.value).trim(),
            performanceLevel: String(body.performanceLevel || 'PL_D').toUpperCase(),
            silLevel,
            safetyFieldbusProtocol: String(body.safetyFieldbusProtocol || 'PROFISAFE').toUpperCase(),
            safetyPlcChecksumLocked: parseStrictBoolean(body.safetyPlcChecksumLocked),
            safetyChecksumHex: String(body.safetyChecksumHex || '').trim(),
            keySwitchInRunMode: parseStrictBoolean(body.keySwitchInRunMode),
            stoSlsAirGapped: parseStrictBoolean(body.stoSlsAirGapped),
            interventionLogRetentionYears,
            iec62443SlAchieved,
            cobotForceLimitVerified: parseStrictBoolean(body.cobotForceLimitVerified),
            eStopDualChannelVerified: parseStrictBoolean(body.eStopDualChannelVerified),
            usbMaintenancePortsLocked: parseStrictBoolean(body.usbMaintenancePortsLocked),
            unpatchedCriticalCveCount,
            status: 'PENDING',
            createdBy: actor.id,
            approvedBy: null,
            approvedAt: null,
            createdAt: new Date().toISOString(),
          };
          s.safetyAssets.push(rec);
          appendAudit(s, {
            action: 'SAFETY_PLC_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: cell.robotRegion,
            resourceType: 'safety_asset',
            resourceId: rec.id,
            summary: `Registered Safety-PLC ${rec.safetyPlcId} on cell ${cell.id}`,
          });
          return rec;
        });

        return sendJson(res, 201, {
          safetyAsset: asset,
          compliance: evaluateSafetyAssetCompliance(asset, cell),
        });
      }

      const plcApproveMatch = pathname.match(/^\/api\/safety-assets\/([^/]+)\/approve$/);
      if (method === 'POST' && plcApproveMatch) {
        const actor = requireAuth(req, res, 'safety_assets:approve');
        if (!actor) return;
        const assetId = plcApproveMatch[1];
        const existing = (state.safetyAssets || []).find((a) => a.id === assetId);
        if (!existing) return sendError(res, 404, 'SAFETY_ASSET_NOT_FOUND', `Safety-PLC "${assetId}" not found`);
        if (!requireRegion(res, actor, existing.robotRegion)) return;
        if (!requireDualControl(res, actor, existing.createdBy, 'Safety-PLC STO/SLS approval')) return;

        const body = await readBody(req, bodyLimitBytes);
        const esig = verifyActorEsigReauth(
          actor,
          body.esigPin,
          body.signatureMeaning,
          ['SAFETY_PLC_STO_AIRGAP_APPROVED'],
          esigLockouts
        );

        const patchFields = {
          ...(body.performanceLevel !== undefined ? { performanceLevel: String(body.performanceLevel).toUpperCase() } : {}),
          ...(body.silLevel !== undefined ? { silLevel: parseOptionalStrictNumber(body.silLevel, 2, 'silLevel') } : {}),
          ...(body.safetyFieldbusProtocol !== undefined
            ? { safetyFieldbusProtocol: String(body.safetyFieldbusProtocol).toUpperCase() }
            : {}),
          ...(body.safetyPlcChecksumLocked !== undefined
            ? { safetyPlcChecksumLocked: parseStrictBoolean(body.safetyPlcChecksumLocked) }
            : {}),
          ...(body.keySwitchInRunMode !== undefined ? { keySwitchInRunMode: parseStrictBoolean(body.keySwitchInRunMode) } : {}),
          ...(body.stoSlsAirGapped !== undefined ? { stoSlsAirGapped: parseStrictBoolean(body.stoSlsAirGapped) } : {}),
          ...(body.interventionLogRetentionYears !== undefined
            ? {
                interventionLogRetentionYears: parseOptionalStrictNumber(
                  body.interventionLogRetentionYears,
                  5,
                  'interventionLogRetentionYears'
                ),
              }
            : {}),
          ...(body.iec62443SlAchieved !== undefined
            ? { iec62443SlAchieved: parseOptionalStrictNumber(body.iec62443SlAchieved, 2, 'iec62443SlAchieved') }
            : {}),
          ...(body.cobotForceLimitVerified !== undefined
            ? { cobotForceLimitVerified: parseStrictBoolean(body.cobotForceLimitVerified) }
            : {}),
          ...(body.eStopDualChannelVerified !== undefined
            ? { eStopDualChannelVerified: parseStrictBoolean(body.eStopDualChannelVerified) }
            : {}),
          ...(body.usbMaintenancePortsLocked !== undefined
            ? { usbMaintenancePortsLocked: parseStrictBoolean(body.usbMaintenancePortsLocked) }
            : {}),
          ...(body.unpatchedCriticalCveCount !== undefined
            ? {
                unpatchedCriticalCveCount: parseOptionalStrictNumber(
                  body.unpatchedCriticalCveCount,
                  0,
                  'unpatchedCriticalCveCount'
                ),
              }
            : {}),
        };

        const updated = store.mutate((s) => {
          const target = s.safetyAssets.find((a) => a.id === assetId);
          if (!target) {
            const err = new Error(`Safety-PLC "${assetId}" not found`);
            err.status = 404;
            err.code = 'SAFETY_ASSET_NOT_FOUND';
            throw err;
          }
          if (target.status === 'APPROVED') {
            const err = new Error(`Safety-PLC "${assetId}" is already APPROVED and immutable`);
            err.status = 409;
            err.code = 'ALREADY_FINALIZED';
            throw err;
          }
          const cell = (s.cells || []).find((c) => c.id === target.cellId);
          const candidate = { ...target, ...patchFields };
          const evalRes = evaluateSafetyAssetCompliance(candidate, cell);
          if (!evalRes.compliant) {
            const err = new Error(`Safety-PLC compliance gate rejected: ${evalRes.reasons.join('; ')}`);
            err.status = 409;
            err.code = 'SAFETY_PLC_GATE_REJECTED';
            err.reasons = evalRes.reasons;
            throw err;
          }
          Object.assign(target, candidate);
          const now = new Date().toISOString();
          target.status = 'APPROVED';
          target.approvedBy = actor.id;
          target.approvedAt = now;
          target.esig = esig;
          const cert = signCertificate(s, 'RBPL1', {
            assetId: target.id,
            cellId: target.cellId,
            safetyPlcId: target.safetyPlcId,
            performanceLevel: target.performanceLevel,
            silLevel: target.silLevel,
            approvedBy: actor.id,
            signatureMeaning: esig.signatureMeaning,
            approvedAt: now,
          });
          target.certToken = cert.token;
          target.certKid = cert.kid;
          appendAudit(s, {
            action: 'SAFETY_PLC_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.robotRegion,
            resourceType: 'safety_asset',
            resourceId: target.id,
            summary: `Approved Safety-PLC ${target.safetyPlcId} with Ed25519 RBPL1`,
          });
          return target;
        });

        await notifyEvent('safety_asset.approved', { assetId: updated.id, cellId: updated.cellId }, updated.robotRegion);
        return sendJson(res, 200, { safetyAsset: updated, certificate: updated.certToken });
      }

      // Audits (ISO 10218 / Notified-Body Validation & Pentest)
      if (method === 'GET' && pathname === '/api/audits') {
        const actor = requireAuth(req, res, 'audits:read');
        if (!actor) return;
        const cellId = urlObj.searchParams.get('cellId');
        const audits = (state.audits || [])
          .filter((a) => (!cellId || a.cellId === cellId) && canAccessRobotRegion(actor, a.robotRegion))
          .map((a) => {
            const cell = (state.cells || []).find((c) => c.id === a.cellId);
            return { ...a, compliance: evaluateRoboAuditCompliance(a, cell) };
          });
        return sendJson(res, 200, { audits });
      }

      if (method === 'POST' && pathname === '/api/audits') {
        const actor = requireAuth(req, res, 'audits:write');
        if (!actor) return;
        const body = await readBody(req, bodyLimitBytes);
        const cell = (state.cells || []).find((c) => c.id === body.cellId);
        if (!cell) return sendError(res, 404, 'CELL_NOT_FOUND', `Cell "${body.cellId}" not found`);
        if (!requireRegion(res, actor, cell.robotRegion)) return;

        const nbCheck = validateNotifiedBodyId(body.notifiedBodyId || cell.notifiedBodyId);
        if (!nbCheck.valid) {
          return sendError(res, 400, 'INVALID_NOTIFIED_BODY_ID', nbCheck.reason);
        }

        const conductedWithinDays = parseOptionalStrictNumber(body.conductedWithinDays, 14, 'conductedWithinDays');
        const openCriticalFindings = parseOptionalStrictNumber(body.openCriticalFindings, 0, 'openCriticalFindings');

        const audit = store.mutate((s) => {
          const rec = {
            id: randomId('aud'),
            cellId: cell.id,
            robotRegion: cell.robotRegion,
            title: String(body.title || 'ISO 10218-2:2025 & EU 2023/1230 Validation Audit').trim(),
            notifiedBodyId: nbCheck.value,
            conductedWithinDays,
            stoBypassAttackBlocked: parseStrictBoolean(body.stoBypassAttackBlocked),
            safetyPlcTamperLogged: parseStrictBoolean(body.safetyPlcTamperLogged),
            pflForceTestPassed: parseStrictBoolean(body.pflForceTestPassed),
            notifiedBodyModuleBPassed: parseStrictBoolean(body.notifiedBodyModuleBPassed),
            openCriticalFindings,
            status: 'PENDING',
            createdBy: actor.id,
            approvedBy: null,
            approvedAt: null,
            createdAt: new Date().toISOString(),
          };
          s.audits.push(rec);
          appendAudit(s, {
            action: 'SAFETY_AUDIT_LOGGED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: cell.robotRegion,
            resourceType: 'audit',
            resourceId: rec.id,
            summary: `Logged safety-cyber validation audit "${rec.title}" (${rec.notifiedBodyId})`,
          });
          return rec;
        });

        return sendJson(res, 201, { audit, compliance: evaluateRoboAuditCompliance(audit, cell) });
      }

      const auditApproveMatch = pathname.match(/^\/api\/audits\/([^/]+)\/approve$/);
      if (method === 'POST' && auditApproveMatch) {
        const actor = requireAuth(req, res, 'audits:approve');
        if (!actor) return;
        const auditId = auditApproveMatch[1];
        const existing = (state.audits || []).find((a) => a.id === auditId);
        if (!existing) return sendError(res, 404, 'AUDIT_NOT_FOUND', `Audit "${auditId}" not found`);
        if (!requireRegion(res, actor, existing.robotRegion)) return;
        if (!requireDualControl(res, actor, existing.createdBy, 'Notified-Body validation audit approval')) return;

        const body = await readBody(req, bodyLimitBytes);
        const esig = verifyActorEsigReauth(
          actor,
          body.esigPin,
          body.signatureMeaning,
          ['ISO10218_NOTIFIED_BODY_AUDIT_APPROVED'],
          esigLockouts
        );

        const patchFields = {
          ...(body.conductedWithinDays !== undefined
            ? { conductedWithinDays: parseOptionalStrictNumber(body.conductedWithinDays, 14, 'conductedWithinDays') }
            : {}),
          ...(body.stoBypassAttackBlocked !== undefined
            ? { stoBypassAttackBlocked: parseStrictBoolean(body.stoBypassAttackBlocked) }
            : {}),
          ...(body.safetyPlcTamperLogged !== undefined
            ? { safetyPlcTamperLogged: parseStrictBoolean(body.safetyPlcTamperLogged) }
            : {}),
          ...(body.pflForceTestPassed !== undefined ? { pflForceTestPassed: parseStrictBoolean(body.pflForceTestPassed) } : {}),
          ...(body.notifiedBodyModuleBPassed !== undefined
            ? { notifiedBodyModuleBPassed: parseStrictBoolean(body.notifiedBodyModuleBPassed) }
            : {}),
          ...(body.openCriticalFindings !== undefined
            ? { openCriticalFindings: parseOptionalStrictNumber(body.openCriticalFindings, 0, 'openCriticalFindings') }
            : {}),
        };

        const updated = store.mutate((s) => {
          const target = s.audits.find((a) => a.id === auditId);
          if (!target) {
            const err = new Error(`Audit "${auditId}" not found`);
            err.status = 404;
            err.code = 'AUDIT_NOT_FOUND';
            throw err;
          }
          if (target.status === 'APPROVED') {
            const err = new Error(`Audit "${auditId}" is already APPROVED and immutable`);
            err.status = 409;
            err.code = 'ALREADY_FINALIZED';
            throw err;
          }
          const cell = (s.cells || []).find((c) => c.id === target.cellId);
          const candidate = { ...target, ...patchFields };
          const evalRes = evaluateRoboAuditCompliance(candidate, cell);
          if (!evalRes.compliant) {
            const err = new Error(`Validation audit gate rejected: ${evalRes.reasons.join('; ')}`);
            err.status = 409;
            err.code = 'AUDIT_GATE_REJECTED';
            err.reasons = evalRes.reasons;
            throw err;
          }
          Object.assign(target, candidate);
          const now = new Date().toISOString();
          target.status = 'APPROVED';
          target.approvedBy = actor.id;
          target.approvedAt = now;
          target.esig = esig;
          const cert = signCertificate(s, 'RBAU1', {
            auditId: target.id,
            cellId: target.cellId,
            notifiedBodyId: target.notifiedBodyId,
            approvedBy: actor.id,
            signatureMeaning: esig.signatureMeaning,
            approvedAt: now,
          });
          target.certToken = cert.token;
          target.certKid = cert.kid;
          appendAudit(s, {
            action: 'SAFETY_AUDIT_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.robotRegion,
            resourceType: 'audit',
            resourceId: target.id,
            summary: `Approved safety validation audit "${target.title}" with Ed25519 RBAU1`,
          });
          return target;
        });

        await notifyEvent('audit.approved', { auditId: updated.id, cellId: updated.cellId }, updated.robotRegion);
        return sendJson(res, 200, { audit: updated, certificate: updated.certToken });
      }

      // Signed Safety-PLC Firmware & AI Safety-Envelope Releases
      if (method === 'GET' && pathname === '/api/firmware-releases') {
        const actor = requireAuth(req, res, 'firmware_releases:read');
        if (!actor) return;
        const cellId = urlObj.searchParams.get('cellId');
        const firmwareReleases = (state.firmwareReleases || [])
          .filter((f) => (!cellId || f.cellId === cellId) && canAccessRobotRegion(actor, f.robotRegion))
          .map((f) => ({ ...f, compliance: evaluateFirmwareReleaseCompliance(f) }));
        return sendJson(res, 200, { firmwareReleases });
      }

      if (method === 'POST' && pathname === '/api/firmware-releases') {
        const actor = requireAuth(req, res, 'firmware_releases:write');
        if (!actor) return;
        const body = await readBody(req, bodyLimitBytes);
        const cell = (state.cells || []).find((c) => c.id === body.cellId);
        if (!cell) return sendError(res, 404, 'CELL_NOT_FOUND', `Cell "${body.cellId}" not found`);
        if (!requireRegion(res, actor, cell.robotRegion)) return;

        const recordType = String(body.recordType || 'SAFETY_PLC_FIRMWARE').toUpperCase();
        if (!['SAFETY_PLC_FIRMWARE', 'AI_SAFETY_ENVELOPE_UPDATE'].includes(recordType)) {
          return sendError(res, 400, 'INVALID_RECORD_TYPE', `Unsupported recordType "${recordType}"`);
        }

        const dualEngineMalwareScanCount = parseOptionalStrictNumber(
          body.dualEngineMalwareScanCount,
          0,
          'dualEngineMalwareScanCount'
        );
        const remediationDays = parseOptionalStrictNumber(body.remediationDays, 5, 'remediationDays');
        const maxForceNewtons =
          body.maxForceNewtons !== undefined && body.maxForceNewtons !== null
            ? parseOptionalStrictNumber(body.maxForceNewtons, null, 'maxForceNewtons')
            : null;
        const maxCobotSpeedMmSec =
          body.maxCobotSpeedMmSec !== undefined && body.maxCobotSpeedMmSec !== null
            ? parseOptionalStrictNumber(body.maxCobotSpeedMmSec, null, 'maxCobotSpeedMmSec')
            : null;

        const item = store.mutate((s) => {
          const rec = {
            id: randomId('fw'),
            cellId: cell.id,
            robotRegion: cell.robotRegion,
            recordType,
            title: String(body.title || 'Signed Safety-PLC Firmware Update').trim(),
            firmwareVersion: String(body.firmwareVersion || '1.0.0').trim(),
            safetyChecksumHex: String(body.safetyChecksumHex || '').trim(),
            signedByOemPki: parseStrictBoolean(body.signedByOemPki),
            safetyChecksumVerified: parseStrictBoolean(body.safetyChecksumVerified),
            dualEngineMalwareScanCount,
            dryRunCellTestPassed: parseStrictBoolean(body.dryRunCellTestPassed),
            rollbackChecksumArchived: parseStrictBoolean(body.rollbackChecksumArchived),
            cveSeverity: String(body.cveSeverity || 'MEDIUM').toUpperCase(),
            remediationDays,
            hardStopEnvelopeIndependent: parseStrictBoolean(body.hardStopEnvelopeIndependent),
            notifiedBodyReassessed: parseStrictBoolean(body.notifiedBodyReassessed),
            maxForceNewtons,
            maxCobotSpeedMmSec,
            status: 'PENDING',
            createdBy: actor.id,
            approvedBy: null,
            approvedAt: null,
            createdAt: new Date().toISOString(),
          };
          s.firmwareReleases.push(rec);
          appendAudit(s, {
            action: 'FIRMWARE_RELEASE_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: cell.robotRegion,
            resourceType: 'firmware_release',
            resourceId: rec.id,
            summary: `Registered ${rec.recordType} "${rec.title}" on cell ${cell.id}`,
          });
          return rec;
        });

        return sendJson(res, 201, {
          firmwareRelease: item,
          compliance: evaluateFirmwareReleaseCompliance(item),
        });
      }

      const fwApproveMatch = pathname.match(/^\/api\/firmware-releases\/([^/]+)\/approve$/);
      if (method === 'POST' && fwApproveMatch) {
        const actor = requireAuth(req, res, 'firmware_releases:approve');
        if (!actor) return;
        const fwId = fwApproveMatch[1];
        const existing = (state.firmwareReleases || []).find((f) => f.id === fwId);
        if (!existing) return sendError(res, 404, 'FIRMWARE_NOT_FOUND', `Firmware release "${fwId}" not found`);
        if (!requireRegion(res, actor, existing.robotRegion)) return;
        if (!requireDualControl(res, actor, existing.createdBy, 'Safety-PLC firmware/envelope approval')) return;

        const body = await readBody(req, bodyLimitBytes);
        const esig = verifyActorEsigReauth(
          actor,
          body.esigPin,
          body.signatureMeaning,
          ['SIGNED_SAFETY_FIRMWARE_APPROVED'],
          esigLockouts
        );

        const patchFields = {
          ...(body.signedByOemPki !== undefined ? { signedByOemPki: parseStrictBoolean(body.signedByOemPki) } : {}),
          ...(body.safetyChecksumVerified !== undefined
            ? { safetyChecksumVerified: parseStrictBoolean(body.safetyChecksumVerified) }
            : {}),
          ...(body.dualEngineMalwareScanCount !== undefined
            ? {
                dualEngineMalwareScanCount: parseOptionalStrictNumber(
                  body.dualEngineMalwareScanCount,
                  0,
                  'dualEngineMalwareScanCount'
                ),
              }
            : {}),
          ...(body.dryRunCellTestPassed !== undefined
            ? { dryRunCellTestPassed: parseStrictBoolean(body.dryRunCellTestPassed) }
            : {}),
          ...(body.rollbackChecksumArchived !== undefined
            ? { rollbackChecksumArchived: parseStrictBoolean(body.rollbackChecksumArchived) }
            : {}),
          ...(body.remediationDays !== undefined
            ? { remediationDays: parseOptionalStrictNumber(body.remediationDays, 5, 'remediationDays') }
            : {}),
          ...(body.hardStopEnvelopeIndependent !== undefined
            ? { hardStopEnvelopeIndependent: parseStrictBoolean(body.hardStopEnvelopeIndependent) }
            : {}),
          ...(body.notifiedBodyReassessed !== undefined
            ? { notifiedBodyReassessed: parseStrictBoolean(body.notifiedBodyReassessed) }
            : {}),
          ...(body.maxForceNewtons !== undefined
            ? { maxForceNewtons: parseOptionalStrictNumber(body.maxForceNewtons, null, 'maxForceNewtons') }
            : {}),
          ...(body.maxCobotSpeedMmSec !== undefined
            ? { maxCobotSpeedMmSec: parseOptionalStrictNumber(body.maxCobotSpeedMmSec, null, 'maxCobotSpeedMmSec') }
            : {}),
        };

        const updated = store.mutate((s) => {
          const target = s.firmwareReleases.find((f) => f.id === fwId);
          if (!target) {
            const err = new Error(`Firmware release "${fwId}" not found`);
            err.status = 404;
            err.code = 'FIRMWARE_NOT_FOUND';
            throw err;
          }
          if (target.status === 'APPROVED') {
            const err = new Error(`Firmware release "${fwId}" is already APPROVED and immutable`);
            err.status = 409;
            err.code = 'ALREADY_FINALIZED';
            throw err;
          }
          const candidate = { ...target, ...patchFields };
          const evalRes = evaluateFirmwareReleaseCompliance(candidate);
          if (!evalRes.compliant) {
            const err = new Error(`Safety firmware/AI envelope gate rejected: ${evalRes.reasons.join('; ')}`);
            err.status = 409;
            err.code = 'FIRMWARE_GATE_REJECTED';
            err.reasons = evalRes.reasons;
            throw err;
          }
          Object.assign(target, candidate);
          const now = new Date().toISOString();
          target.status = 'APPROVED';
          target.approvedBy = actor.id;
          target.approvedAt = now;
          target.esig = esig;
          const cert = signCertificate(s, 'RBFW1', {
            releaseId: target.id,
            cellId: target.cellId,
            recordType: target.recordType,
            firmwareVersion: target.firmwareVersion,
            approvedBy: actor.id,
            signatureMeaning: esig.signatureMeaning,
            approvedAt: now,
          });
          target.certToken = cert.token;
          target.certKid = cert.kid;
          appendAudit(s, {
            action: 'FIRMWARE_RELEASE_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.robotRegion,
            resourceType: 'firmware_release',
            resourceId: target.id,
            summary: `Approved ${target.recordType} "${target.title}" with Ed25519 RBFW1`,
          });
          return target;
        });

        await notifyEvent('firmware.approved', { releaseId: updated.id, cellId: updated.cellId }, updated.robotRegion);
        return sendJson(res, 200, { firmwareRelease: updated, certificate: updated.certToken });
      }

      // 24h MSA / EU CRA / OSHA Safety-Cyber Incidents
      if (method === 'GET' && pathname === '/api/incidents') {
        const actor = requireAuth(req, res, 'incidents:read');
        if (!actor) return;
        const cellId = urlObj.searchParams.get('cellId');
        const incidents = (state.incidents || [])
          .filter((i) => (!cellId || i.cellId === cellId) && canAccessRobotRegion(actor, i.robotRegion))
          .map((i) => ({ ...i, deadlines: evaluateRoboIncidentDeadlines(i) }));
        return sendJson(res, 200, { incidents });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const actor = requireAuth(req, res, 'incidents:write');
        if (!actor) return;
        const body = await readBody(req, bodyLimitBytes);
        const cell = (state.cells || []).find((c) => c.id === body.cellId);
        if (!cell) return sendError(res, 404, 'CELL_NOT_FOUND', `Cell "${body.cellId}" not found`);
        if (!requireRegion(res, actor, cell.robotRegion)) return;

        let detectedAt = new Date().toISOString();
        if (body.detectedAt !== undefined && body.detectedAt !== null && body.detectedAt !== '') {
          const parsedMs = new Date(body.detectedAt).getTime();
          if (!Number.isFinite(parsedMs)) {
            return sendError(res, 400, 'INVALID_TIMESTAMP', 'detectedAt must be a valid ISO-8601 timestamp');
          }
          detectedAt = new Date(parsedMs).toISOString();
        }

        const inc = store.mutate((s) => {
          const dl = evaluateRoboIncidentDeadlines({ detectedAt, status: 'OPEN' });
          const rec = {
            id: randomId('inc'),
            cellId: cell.id,
            robotRegion: cell.robotRegion,
            incidentType: String(body.incidentType || 'SAFETY_PLC_TAMPER_ATTEMPT').toUpperCase(),
            severity: String(body.severity || 'CRITICAL').toUpperCase(),
            title: String(body.title || 'Unauthorized Safety-PLC Intervention Detected').trim(),
            description: String(body.description || '').trim(),
            detectedAt,
            msaCra24hDeadlineAt: dl.msaCra24hDeadlineAt,
            formal72hDeadlineAt: dl.formal72hDeadlineAt,
            forensic15dDeadlineAt: dl.forensic15dDeadlineAt,
            status: 'OPEN',
            createdBy: actor.id,
            closedBy: null,
            closedAt: null,
            createdAt: new Date().toISOString(),
          };
          s.incidents.push(rec);
          appendAudit(s, {
            action: 'ROBOT_INCIDENT_OPENED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: cell.robotRegion,
            resourceType: 'incident',
            resourceId: rec.id,
            summary: `Opened ${rec.incidentType} incident "${rec.title}" (24h MSA/CRA clock started)`,
          });
          return rec;
        });

        await notifyEvent('incident.opened', { incidentId: inc.id, cellId: inc.cellId }, inc.robotRegion);
        return sendJson(res, 201, { incident: inc, gate: evaluateCellGate(store.getState(), cell.id) });
      }

      const incCloseMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/);
      if (method === 'POST' && incCloseMatch) {
        const actor = requireAuth(req, res, 'incidents:close');
        if (!actor) return;
        const incId = incCloseMatch[1];
        const existing = (state.incidents || []).find((i) => i.id === incId);
        if (!existing) return sendError(res, 404, 'INCIDENT_NOT_FOUND', `Incident "${incId}" not found`);
        if (!requireRegion(res, actor, existing.robotRegion)) return;
        if (!requireDualControl(res, actor, existing.createdBy, 'safety-cyber incident closure')) return;

        const body = await readBody(req, bodyLimitBytes);
        const esig = verifyActorEsigReauth(
          actor,
          body.esigPin,
          body.signatureMeaning,
          ['ROBOT_SAFETY_CYBER_INCIDENT_CLOSED'],
          esigLockouts
        );
        const msaNotified = parseStrictBoolean(body.msaNotified);
        const rootCauseSummary = String(body.rootCauseSummary || '').trim();
        if (!msaNotified || !rootCauseSummary) {
          return sendError(
            res,
            409,
            'INCIDENT_CLOSURE_INCOMPLETE',
            'Both msaNotified=true and non-empty rootCauseSummary are required before closing a robotics safety-cyber incident'
          );
        }

        const updated = store.mutate((s) => {
          const target = s.incidents.find((i) => i.id === incId);
          if (!target) {
            const err = new Error(`Incident "${incId}" not found`);
            err.status = 404;
            err.code = 'INCIDENT_NOT_FOUND';
            throw err;
          }
          if (target.status === 'CLOSED') {
            const err = new Error(`Incident "${incId}" is already CLOSED and immutable`);
            err.status = 409;
            err.code = 'ALREADY_FINALIZED';
            throw err;
          }
          const now = new Date().toISOString();
          target.status = 'CLOSED';
          target.msaNotified = true;
          target.msaReference = String(body.msaReference || 'MSA-CRA-2027-ACK').trim();
          target.rootCauseSummary = rootCauseSummary;
          target.closedBy = actor.id;
          target.closedAt = now;
          target.esig = esig;
          const cert = signCertificate(s, 'RBIN1', {
            incidentId: target.id,
            cellId: target.cellId,
            msaReference: target.msaReference,
            closedBy: actor.id,
            signatureMeaning: esig.signatureMeaning,
            closedAt: now,
          });
          target.certToken = cert.token;
          target.certKid = cert.kid;
          appendAudit(s, {
            action: 'ROBOT_INCIDENT_CLOSED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.robotRegion,
            resourceType: 'incident',
            resourceId: target.id,
            summary: `Closed safety-cyber incident "${target.title}" with Ed25519 RBIN1`,
          });
          return target;
        });

        await notifyEvent('incident.closed', { incidentId: updated.id, cellId: updated.cellId }, updated.robotRegion);
        return sendJson(res, 200, { incident: updated, certificate: updated.certToken });
      }

      // Robot OEMs, System Integrators & Notified Bodies
      if (method === 'GET' && pathname === '/api/vendors') {
        const actor = requireAuth(req, res, 'vendors:read');
        if (!actor) return;
        const cellId = urlObj.searchParams.get('cellId');
        const vendors = (state.vendors || []).filter(
          (v) => (!cellId || v.cellId === cellId) && canAccessRobotRegion(actor, v.robotRegion)
        );
        return sendJson(res, 200, { vendors });
      }

      if (method === 'POST' && pathname === '/api/vendors') {
        const actor = requireAuth(req, res, 'vendors:write');
        if (!actor) return;
        const body = await readBody(req, bodyLimitBytes);
        const cell = (state.cells || []).find((c) => c.id === body.cellId);
        if (!cell) return sendError(res, 404, 'CELL_NOT_FOUND', `Cell "${body.cellId}" not found`);
        if (!requireRegion(res, actor, cell.robotRegion)) return;

        const nbCheck = validateNotifiedBodyId(body.notifiedBodyId || cell.notifiedBodyId);
        if (!nbCheck.valid) {
          return sendError(res, 400, 'INVALID_NOTIFIED_BODY_ID', nbCheck.reason);
        }

        const vendor = store.mutate((s) => {
          const rec = {
            id: randomId('vnd'),
            cellId: cell.id,
            robotRegion: cell.robotRegion,
            name: String(body.name || 'Certified Robot System Integrator').trim(),
            category: String(body.category || 'ROBOT_OEM').toUpperCase(),
            notifiedBodyId: nbCheck.value,
            iec62443Certified: Boolean(body.iec62443Certified),
            sbomDelivered: Boolean(body.sbomDelivered),
            status: 'PENDING',
            createdBy: actor.id,
            approvedBy: null,
            approvedAt: null,
            createdAt: new Date().toISOString(),
          };
          s.vendors.push(rec);
          appendAudit(s, {
            action: 'ROBOT_VENDOR_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: cell.robotRegion,
            resourceType: 'vendor',
            resourceId: rec.id,
            summary: `Registered robotics partner "${rec.name}" (${rec.category})`,
          });
          return rec;
        });

        return sendJson(res, 201, { vendor });
      }

      const vendorApproveMatch = pathname.match(/^\/api\/vendors\/([^/]+)\/approve$/);
      if (method === 'POST' && vendorApproveMatch) {
        const actor = requireAuth(req, res, 'vendors:approve');
        if (!actor) return;
        const vendorId = vendorApproveMatch[1];
        const existing = (state.vendors || []).find((v) => v.id === vendorId);
        if (!existing) return sendError(res, 404, 'VENDOR_NOT_FOUND', `Vendor "${vendorId}" not found`);
        if (!requireRegion(res, actor, existing.robotRegion)) return;
        if (!requireDualControl(res, actor, existing.createdBy, 'Robot OEM / Integrator approval')) return;

        const body = await readBody(req, bodyLimitBytes);
        const esig = verifyActorEsigReauth(
          actor,
          body.esigPin,
          body.signatureMeaning,
          ['ROBOT_OEM_INTEGRATOR_APPROVED'],
          esigLockouts
        );

        const updated = store.mutate((s) => {
          const target = s.vendors.find((v) => v.id === vendorId);
          if (!target) {
            const err = new Error(`Vendor "${vendorId}" not found`);
            err.status = 404;
            err.code = 'VENDOR_NOT_FOUND';
            throw err;
          }
          if (target.status === 'APPROVED') {
            const err = new Error(`Vendor "${vendorId}" is already APPROVED and immutable`);
            err.status = 409;
            err.code = 'ALREADY_FINALIZED';
            throw err;
          }
          const now = new Date().toISOString();
          target.status = 'APPROVED';
          target.approvedBy = actor.id;
          target.approvedAt = now;
          target.esig = esig;
          const cert = signCertificate(s, 'RBVN1', {
            vendorId: target.id,
            cellId: target.cellId,
            name: target.name,
            category: target.category,
            approvedBy: actor.id,
            signatureMeaning: esig.signatureMeaning,
            approvedAt: now,
          });
          target.certToken = cert.token;
          target.certKid = cert.kid;
          appendAudit(s, {
            action: 'ROBOT_VENDOR_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.robotRegion,
            resourceType: 'vendor',
            resourceId: target.id,
            summary: `Approved robotics partner "${target.name}" with Ed25519 RBVN1`,
          });
          return target;
        });

        await notifyEvent('vendor.approved', { vendorId: updated.id, cellId: updated.cellId }, updated.robotRegion);
        return sendJson(res, 200, { vendor: updated, certificate: updated.certToken });
      }

      // Time-Bounded Non-Statutory Compensating-Control Waivers (Blocks Non-Waivable Controls with 403!)
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, res, 'waivers:read');
        if (!actor) return;
        const waivers = (state.waivers || []).filter((w) => canAccessRobotRegion(actor, w.robotRegion));
        return sendJson(res, 200, { waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, res, 'waivers:write');
        if (!actor) return;
        const body = await readBody(req, bodyLimitBytes);
        const cell = (state.cells || []).find((c) => c.id === body.cellId);
        if (!cell) return sendError(res, 404, 'CELL_NOT_FOUND', `Cell "${body.cellId}" not found`);
        if (!requireRegion(res, actor, cell.robotRegion)) return;

        const controlCode = String(body.controlCode || '').trim().toUpperCase();
        if (NON_WAIVABLE_CODES.has(controlCode)) {
          return sendError(
            res,
            403,
            'NON_WAIVABLE_STATUTORY_SAFETY_CONTROL',
            `Statutory safety-cyber control "${controlCode}" under EU 2023/1230 / ISO 10218-1:2025 cannot be waived`
          );
        }
        const validCode = MANDATORY_CONTROLS.some((c) => c.code === controlCode);
        if (!validCode) {
          return sendError(res, 400, 'UNKNOWN_CONTROL_CODE', `Unknown control code "${controlCode}"`);
        }

        const rawDays = body.durationDays !== undefined ? parseStrictFiniteNumber(body.durationDays) : 30;
        if (rawDays === null || rawDays < 1) {
          return sendError(res, 400, 'INVALID_WAIVER_DURATION', 'durationDays must be a finite number >= 1 (max statutory cap 90 days)');
        }
        const days = Math.min(90, Math.floor(rawDays));
        const waiver = store.mutate((s) => {
          const now = new Date();
          const rec = {
            id: randomId('wav'),
            cellId: cell.id,
            robotRegion: cell.robotRegion,
            controlCode,
            durationDays: days,
            compensatingControl: String(body.compensatingControl || 'Hardwired temporary light-curtain + EHS escort').trim(),
            expiresAt: new Date(now.getTime() + days * 24 * 3600 * 1000).toISOString(),
            status: 'PENDING',
            createdBy: actor.id,
            approvedBy: null,
            approvedAt: null,
            createdAt: now.toISOString(),
          };
          s.waivers.push(rec);
          appendAudit(s, {
            action: 'WAIVER_REQUESTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: cell.robotRegion,
            resourceType: 'waiver',
            resourceId: rec.id,
            summary: `Requested ${days}d compensating-control waiver for ${controlCode} on ${cell.id}`,
          });
          return rec;
        });

        return sendJson(res, 201, { waiver });
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        const actor = requireAuth(req, res, 'waivers:approve');
        if (!actor) return;
        const waiverId = waiverApproveMatch[1];
        const existing = (state.waivers || []).find((w) => w.id === waiverId);
        if (!existing) return sendError(res, 404, 'WAIVER_NOT_FOUND', `Waiver "${waiverId}" not found`);
        if (NON_WAIVABLE_CODES.has(existing.controlCode)) {
          return sendError(
            res,
            403,
            'NON_WAIVABLE_STATUTORY_SAFETY_CONTROL',
            `Statutory safety-cyber control "${existing.controlCode}" cannot be waived`
          );
        }
        if (!requireRegion(res, actor, existing.robotRegion)) return;
        if (!requireDualControl(res, actor, existing.createdBy, 'compensating-control waiver approval')) return;

        const body = await readBody(req, bodyLimitBytes);
        const esig = verifyActorEsigReauth(
          actor,
          body.esigPin,
          body.signatureMeaning,
          ['MACHINERY_COMPENSATING_WAIVER_APPROVED'],
          esigLockouts
        );

        const updated = store.mutate((s) => {
          const target = s.waivers.find((w) => w.id === waiverId);
          if (!target) {
            const err = new Error(`Waiver "${waiverId}" not found`);
            err.status = 404;
            err.code = 'WAIVER_NOT_FOUND';
            throw err;
          }
          if (target.status === 'APPROVED') {
            const err = new Error(`Waiver "${waiverId}" is already APPROVED and immutable`);
            err.status = 409;
            err.code = 'ALREADY_FINALIZED';
            throw err;
          }
          if (target.expiresAt && new Date(target.expiresAt).getTime() <= Date.now()) {
            const err = new Error(`Waiver "${waiverId}" expired at ${target.expiresAt} and cannot be approved`);
            err.status = 409;
            err.code = 'WAIVER_EXPIRED';
            throw err;
          }
          const now = new Date().toISOString();
          target.status = 'APPROVED';
          target.approvedBy = actor.id;
          target.approvedAt = now;
          target.esig = esig;
          const cert = signCertificate(s, 'RBWA1', {
            waiverId: target.id,
            cellId: target.cellId,
            controlCode: target.controlCode,
            expiresAt: target.expiresAt,
            approvedBy: actor.id,
            signatureMeaning: esig.signatureMeaning,
            approvedAt: now,
          });
          target.certToken = cert.token;
          target.certKid = cert.kid;
          appendAudit(s, {
            action: 'WAIVER_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.robotRegion,
            resourceType: 'waiver',
            resourceId: target.id,
            summary: `Approved waiver for ${target.controlCode} with Ed25519 RBWA1`,
          });
          return target;
        });

        await notifyEvent('waiver.approved', { waiverId: updated.id, cellId: updated.cellId }, updated.robotRegion);
        return sendJson(res, 200, { waiver: updated, certificate: updated.certToken });
      }

      // Global Plant Commissioning Freeze / Unfreeze
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, res, 'governance:freeze');
        if (!actor) return;
        const body = await readBody(req, bodyLimitBytes);
        const freeze = Boolean(body.freeze);
        const reason = freeze ? String(body.reason || 'EU Market Surveillance / Plant Safety Freeze').trim() : null;

        const gov = store.mutate((s) => {
          s.governance = {
            globalFreeze: freeze,
            freezeReason: reason,
            frozenAt: freeze ? new Date().toISOString() : null,
            frozenBy: freeze ? actor.id : null,
          };
          appendAudit(s, {
            action: freeze ? 'GLOBAL_PLANT_FREEZE_ENABLED' : 'GLOBAL_PLANT_FREEZE_CLEARED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'governance',
            resourceId: 'global',
            summary: freeze ? `Activated global robotics safety freeze: ${reason}` : 'Cleared global robotics safety freeze',
          });
          return s.governance;
        });

        await notifyEvent('governance.freeze_changed', gov, 'ALL');
        return sendJson(res, 200, { governance: gov });
      }

      // 24h Posture Radar Sweep + Ed25519 RBPR1 Attestation
      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, res, 'radar:run');
        if (!actor) return;
        const summary = computePortfolioSummary(state, actor.regionScope);
        const run = store.mutate((s) => {
          const now = new Date().toISOString();
          const runId = randomId('rdr');
          const cert = signCertificate(s, 'RBPR1', {
            runId,
            regionScope: summary.regionScope,
            passedCells: summary.passedCells,
            totalCells: summary.totalCells,
            totalBlockers: summary.totalBlockers,
            totalExposureCents: summary.totalExposureCents,
            executedBy: actor.id,
            executedAt: now,
          });
          const rec = {
            id: runId,
            regionScope: summary.regionScope,
            passedCells: summary.passedCells,
            totalCells: summary.totalCells,
            totalBlockers: summary.totalBlockers,
            totalExposureUsd: summary.totalExposureUsd,
            certToken: cert.token,
            certKid: cert.kid,
            executedBy: actor.id,
            executedAt: now,
          };
          s.radarRuns.unshift(rec);
          s.radarRuns = s.radarRuns.slice(0, 50);
          appendAudit(s, {
            action: 'POSTURE_RADAR_EXECUTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: summary.regionScope,
            resourceType: 'radar',
            resourceId: rec.id,
            summary: `Executed 24h robotics posture radar (${summary.passedCells}/${summary.totalCells} PASS) sealed with RBPR1`,
          });
          return rec;
        });

        await notifyEvent('radar.completed', { runId: run.id, totalBlockers: run.totalBlockers }, run.regionScope);
        return sendJson(res, 200, { radar: run, certificate: run.certToken, summary });
      }

      // Ed25519 Signing Key Rotation (Dual-Key JWKS Continuity)
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, res, 'keys:rotate');
        if (!actor) return;
        const nextKey = store.mutate((s) => {
          const rec = rotateSigningKey(s, actor);
          appendAudit(s, {
            action: 'SIGNING_KEY_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'jwks',
            resourceId: rec.kid,
            summary: `Rotated Ed25519 signing key -> ${rec.kid}`,
          });
          return rec;
        });
        return sendJson(res, 200, { activeKid: nextKey.kid, jwks: getJwksDocument(store.getState()) });
      }

      // 10-Year EU 2023/1230 Annex IV Technical File AES-256-GCM AAD Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, res, 'vault:read');
        if (!actor) return;
        const records = ((state.vault && state.vault.records) || [])
          .filter((r) => canAccessRobotRegion(actor, r.robotRegion))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, {
          activeKekId: state.vault ? state.vault.activeKekId : null,
          records,
        });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, res, 'vault:write');
        if (!actor) return;
        const body = await readBody(req, bodyLimitBytes);
        const cell = body.cellId ? (state.cells || []).find((c) => c.id === body.cellId) : null;
        if (body.cellId && !cell) {
          return sendError(res, 404, 'CELL_NOT_FOUND', `Cell "${body.cellId}" not found`);
        }
        const robotRegion = String((cell && cell.robotRegion) || body.robotRegion || 'EU_MACHINERY_2023_1230').toUpperCase();
        if (!ROBOT_REGIONS.includes(robotRegion)) {
          return sendError(res, 400, 'INVALID_ROBOT_REGION', `Unsupported robotRegion "${robotRegion}"`);
        }
        if (!requireRegion(res, actor, robotRegion)) return;

        const meta = store.mutate((s) => {
          const rec = storeVaultDocument(s, { ...body, robotRegion }, actor);
          appendAudit(s, {
            action: 'VAULT_DOCUMENT_SEALED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: robotRegion,
            resourceType: 'vault',
            resourceId: rec.id,
            summary: `Sealed Annex IV Technical File "${rec.title}" (10-yr AES-256-GCM AAD)`,
          });
          return rec;
        });
        return sendJson(res, 201, { record: meta });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, res, 'vault:rotate');
        if (!actor) return;
        const result = store.mutate((s) => {
          const resObj = rotateVaultKek(s, actor);
          appendAudit(s, {
            action: 'VAULT_KEK_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'vault',
            resourceId: resObj.newKekId,
            summary: `Rotated Annex IV Vault KEK (${resObj.oldKekId} -> ${resObj.newKekId}, ${resObj.rewrapped} DEKs rewrapped)`,
          });
          return resObj;
        });
        return sendJson(res, 200, result);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        const actor = requireAuth(req, res, 'vault:decrypt');
        if (!actor) return;
        const recordId = vaultDecryptMatch[1];
        const target = ((state.vault && state.vault.records) || []).find((r) => r.id === recordId);
        if (target && !requireRegion(res, actor, target.robotRegion)) return;
        const doc = decryptVaultDocument(state, recordId);
        store.mutate((s) => {
          appendAudit(s, {
            action: 'VAULT_DOCUMENT_DECRYPTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: doc.robotRegion,
            resourceType: 'vault',
            resourceId: doc.id,
            summary: `Decrypted Annex IV Technical File "${doc.title}"`,
          });
        });
        return sendJson(res, 200, { record: doc });
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, res, 'vault:hold');
        if (!actor) return;
        const recordId = vaultHoldMatch[1];
        const existingRec = ((state.vault && state.vault.records) || []).find((r) => r.id === recordId);
        if (existingRec && !requireRegion(res, actor, existingRec.robotRegion)) return;
        const body = await readBody(req, bodyLimitBytes);
        const rec = store.mutate((s) => {
          const updated = setVaultLegalHold(s, recordId, parseStrictBoolean(body.hold), body.reason);
          appendAudit(s, {
            action: updated.legalHold ? 'VAULT_LEGAL_HOLD_SET' : 'VAULT_LEGAL_HOLD_RELEASED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: updated.robotRegion,
            resourceType: 'vault',
            resourceId: updated.id,
            summary: `${updated.legalHold ? 'Enabled' : 'Released'} legal hold on Annex IV vault doc ${updated.id}`,
          });
          return updated;
        });
        return sendJson(res, 200, { record: rec });
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, res, 'vault:shred');
        if (!actor) return;
        const recordId = vaultShredMatch[1];
        const existingRec = ((state.vault && state.vault.records) || []).find((r) => r.id === recordId);
        if (existingRec && !requireRegion(res, actor, existingRec.robotRegion)) return;
        const body = await readBody(req, bodyLimitBytes);

        let overrideAuthorized = false;
        let overrideEsig = null;
        const overrideReason = String(body.overrideReason || '').trim();
        if (parseStrictBoolean(body.overrideRetention)) {
          if (actor.role !== 'ADMIN' && actor.role !== 'ROBOTICS_SAFETY_DIRECTOR') {
            return sendError(
              res,
              403,
              'STATUTORY_OVERRIDE_FORBIDDEN',
              'Only ADMIN or ROBOTICS_SAFETY_DIRECTOR with 2FA e-Signature can invoke statutory retention override'
            );
          }
          if (overrideReason.length < 10) {
            return sendError(
              res,
              400,
              'MISSING_STATUTORY_OVERRIDE_REASON',
              'overrideReason (>=10 chars legal/MSA justification) is required for early Annex IV shred override'
            );
          }
          overrideEsig = verifyActorEsigReauth(
            actor,
            body.esigPin,
            body.signatureMeaning,
            ['ANNEX_IV_STATUTORY_SHRED_OVERRIDE'],
            esigLockouts
          );
          overrideAuthorized = true;
        }

        const rec = store.mutate((s) => {
          const updated = shredVaultDocument(s, recordId, {
            overrideAuthorized,
            overrideReason,
            overrideEsig,
          });
          appendAudit(s, {
            action: 'VAULT_DOCUMENT_SHREDDED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: updated.robotRegion,
            resourceType: 'vault',
            resourceId: updated.id,
            summary: overrideAuthorized
              ? `Cryptographically shredded Annex IV vault doc ${updated.id} under e-Signed statutory override (${overrideReason})`
              : `Cryptographically shredded Annex IV vault doc ${updated.id}`,
          });
          return updated;
        });
        return sendJson(res, 200, { record: rec });
      }

      // Portal Invite Management & JTI Revocation
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, res, 'portal:admin');
        if (!actor) return;
        const cellRegions = new Map((state.cells || []).map((c) => [c.id, c.robotRegion]));
        const invites = (state.portalInvites || [])
          .filter((i) => {
            const reg = cellRegions.get(i.cellId) || 'EU_MACHINERY_2023_1230';
            return canAccessRobotRegion(actor, reg);
          })
          .map((i) => ({
            id: i.id,
            code: i.code,
            cellId: i.cellId,
            partnerName: i.partnerName,
            partnerRole: i.partnerRole,
            status: i.status,
            expiresAt: i.expiresAt,
            createdAt: i.createdAt,
          }));
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, res, 'portal:admin');
        if (!actor) return;
        const body = await readBody(req, bodyLimitBytes);
        const cell = (state.cells || []).find((c) => c.id === body.cellId);
        if (!cell) return sendError(res, 404, 'CELL_NOT_FOUND', `Cell "${body.cellId}" not found`);
        if (!requireRegion(res, actor, cell.robotRegion)) return;
        const pin = String(body.pin || '').trim();
        if (pin.length < 6) {
          return sendError(res, 400, 'WEAK_PORTAL_PIN', 'Portal PIN must be at least 6 characters');
        }
        const ttlHours = parseStrictFiniteNumber(body.ttlHours ?? 72);
        const clampedTtlHours = ttlHours === null ? 72 : Math.min(720, Math.max(1, ttlHours));
        const invite = store.mutate((s) => {
          const rec = {
            id: randomId('inv'),
            code: `NB-INV-${randomId('c').slice(-6).toUpperCase()}`,
            cellId: cell.id,
            partnerName: String(body.partnerName || 'TUV SUD Notified Body #0123').trim(),
            partnerRole: String(body.partnerRole || 'NOTIFIED_BODY_ASSESSOR').toUpperCase(),
            pinHash: hashSecretPin(pin),
            status: 'ACTIVE',
            expiresAt: new Date(Date.now() + clampedTtlHours * 3600 * 1000).toISOString(),
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          s.portalInvites.push(rec);
          appendAudit(s, {
            action: 'PORTAL_INVITE_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: cell.robotRegion,
            resourceType: 'portal',
            resourceId: rec.id,
            summary: `Created Notified-Body/OEM portal invite for ${rec.partnerName} on ${cell.id}`,
          });
          return rec;
        });
        return sendJson(res, 201, {
          invite: {
            id: invite.id,
            code: invite.code,
            cellId: invite.cellId,
            partnerName: invite.partnerName,
            partnerRole: invite.partnerRole,
            status: invite.status,
            expiresAt: invite.expiresAt,
          },
        });
      }

      if (method === 'POST' && pathname === '/api/portal/revoke-jti') {
        const actor = requireAuth(req, res, 'portal:admin');
        if (!actor) return;
        const body = await readBody(req, bodyLimitBytes);
        const jti = String(body.jti || '').trim();
        if (!jti) return sendError(res, 400, 'MISSING_JTI', 'jti is required');
        store.mutate((s) => {
          if (!Array.isArray(s.revokedJtis)) s.revokedJtis = [];
          if (!s.revokedJtis.includes(jti)) s.revokedJtis.push(jti);
          appendAudit(s, {
            action: 'PORTAL_JTI_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'portal',
            resourceId: jti,
            summary: `Revoked external portal session JTI ${jti}`,
          });
        });
        return sendJson(res, 200, { revoked: true, jti });
      }

      // SSRF-Hardened Dual-Secret HMAC Webhooks (GET redacts secrets; secret returned once on create/rotate)
      if (method === 'GET' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, res, 'webhooks:read');
        if (!actor) return;
        return sendJson(res, 200, {
          webhooks: (state.webhooks || []).map(sanitizeWebhookMeta),
          deliveries: (state.webhookDeliveries || []).slice(0, 50),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, res, 'webhooks:write');
        if (!actor) return;
        const body = await readBody(req, bodyLimitBytes);
        const hook = store.mutate((s) => {
          const rec = createWebhook(s, body, webhookOptions());
          appendAudit(s, {
            action: 'WEBHOOK_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook',
            resourceId: rec.id,
            summary: `Registered webhook "${rec.name}" -> ${rec.url}`,
          });
          return rec;
        });
        return sendJson(res, 201, { webhook: hook });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, res, 'webhooks:write');
        if (!actor) return;
        const hook = store.mutate((s) => {
          const rec = rotateWebhookSecret(s, whRotateMatch[1]);
          appendAudit(s, {
            action: 'WEBHOOK_SECRET_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook',
            resourceId: rec.id,
            summary: `Rotated dual-secret HMAC signing key for webhook ${rec.id}`,
          });
          return rec;
        });
        return sendJson(res, 200, { webhook: hook });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(req, res, 'webhooks:write');
        if (!actor) return;
        const delivery = await replayDelivery(state, whReplayMatch[1], webhookOptions(true));
        return sendJson(res, 200, { delivery });
      }

      // Exports: Dossier JSON, 6-Section Printable A4 HTML, Formula-Safe BOM CSVs
      if (method === 'GET' && pathname === '/api/exports/dossier.json') {
        const actor = requireAuth(req, res, 'exports:read');
        if (!actor) return;
        const cellId = urlObj.searchParams.get('cellId') || null;
        return sendJson(res, 200, buildRegulatoryDossierJson(state, actor, cellId));
      }

      if (method === 'GET' && pathname === '/api/exports/dossier.html') {
        const actor = requireAuth(req, res, 'exports:read');
        if (!actor) return;
        const cellId = urlObj.searchParams.get('cellId') || null;
        const html = buildRegulatoryDossierHtml(state, actor, cellId);
        setSecurityHeaders(res, false, DOSSIER_STYLE_SHA256);
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(html);
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/cells.csv') {
        const actor = requireAuth(req, res, 'exports:read');
        if (!actor) return;
        const buf = exportCellsCsv(state, actor);
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="robosecforge-cells.csv"',
        });
        res.end(buf);
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/safety-assets.csv') {
        const actor = requireAuth(req, res, 'exports:read');
        if (!actor) return;
        const buf = exportSafetyAssetsCsv(state, actor);
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="robosecforge-safety-plcs.csv"',
        });
        res.end(buf);
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/firmware-releases.csv') {
        const actor = requireAuth(req, res, 'exports:read');
        if (!actor) return;
        const buf = exportFirmwareReleasesCsv(state, actor);
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="robosecforge-firmware.csv"',
        });
        res.end(buf);
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
        const actor = requireAuth(req, res, 'exports:read');
        if (!actor) return;
        const buf = exportIncidentsCsv(state, actor);
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="robosecforge-incidents.csv"',
        });
        res.end(buf);
        return;
      }

      // Tamper-Evident SHA-256 Audit Chain (integrity checked globally; entries filtered by actor regionScope)
      if (method === 'GET' && pathname === '/api/audit-log') {
        const actor = requireAuth(req, res, 'audit:read');
        if (!actor) return;
        const integrity = verifyAuditChain(state.auditLog || []);
        const scopedEntries = (state.auditLog || [])
          .filter((e) => !e.regionScope || e.regionScope === 'ALL' || canAccessRobotRegion(actor, e.regionScope))
          .slice(-100)
          .reverse();
        return sendJson(res, 200, {
          integrity,
          entries: scopedEntries,
        });
      }

      // Static UI Routes (Strict CSP Studio, Portal, CORS-enabled Shadow-DOM Widget)
      if (method === 'GET') {
        let relFile = pathname === '/' ? 'index.html' : pathname === '/portal' ? 'portal.html' : pathname.replace(/^\/+/, '');
        if (relFile.includes(':') || relFile.includes('\0')) {
          return sendError(res, 403, 'FORBIDDEN_PATH', 'Static path traversal blocked');
        }
        const resolved = path.resolve(PUBLIC_DIR, relFile);
        const relCheck = path.relative(PUBLIC_DIR, resolved);
        if (relCheck.startsWith('..') || path.isAbsolute(relCheck)) {
          return sendError(res, 403, 'FORBIDDEN_PATH', 'Static path traversal blocked');
        }
        if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
          const ext = path.extname(resolved).toLowerCase();
          setSecurityHeaders(res, CORS_PUBLIC_PATHS.has(pathname));
          res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
          res.end(fs.readFileSync(resolved));
          return;
        }
      }

      return sendError(res, 404, 'NOT_FOUND', `Route ${method} ${pathname} not found`);
    } catch (err) {
      if (res.headersSent) {
        if (!res.writableEnded) res.end();
        return;
      }
      const status = err.status || 500;
      const code = err.code || 'INTERNAL_ERROR';
      const extra = {};
      const extraHeaders = {};
      if (err.reasons) extra.reasons = err.reasons;
      if (err.retryAfterSec) {
        extra.retryAfterSec = err.retryAfterSec;
        extraHeaders['Retry-After'] = String(err.retryAfterSec);
      }
      return sendError(res, status, code, err.message || 'Internal Server Error', extra, extraHeaders);
    }
  });

  async function start(port = 4126, host = '127.0.0.1') {
    await new Promise((resolve, reject) => {
      const onErr = (err) => {
        server.off('listening', onListen);
        reject(err);
      };
      const onListen = () => {
        server.off('error', onErr);
        resolve();
      };
      server.once('error', onErr);
      server.once('listening', onListen);
      server.listen(port, host);
    });
    const addr = server.address();
    return { port: addr.port, host: addr.address, url: `http://${addr.address}:${addr.port}` };
  }

  async function close() {
    sseHub.closeAll();
    if (typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
    await new Promise((resolve) => server.close(() => resolve()));
  }

  return { server, store, sseHub, esigLockouts, portalPinLockouts, start, close };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4126);
  const host = process.env.HOST || '127.0.0.1';
  const dataFile = process.env.ROBOSECFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'robosecforge-state.json');
  const app = createApp({ dataFile, allowLoopbackWebhooks: process.env.ALLOW_LOOPBACK_WEBHOOKS === '1' });
  app.start(port, host).then(
    (info) => {
      console.log(`RoboSecForge v${APP_VERSION} listening on ${info.url} (EU 2023/1230 & ISO 10218-1/2:2025 Studio)`);
    },
    (err) => {
      console.error(`RoboSecForge failed to start: ${err.message}`);
      process.exit(1);
    }
  );
}

module.exports = { createApp, APP_VERSION };
