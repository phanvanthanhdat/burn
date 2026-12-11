'use strict';

const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const path = require('path');

const {
  randomId,
  sanitizeObject,
  normalizeSlug,
  hashPin,
  verifyPin,
  signToken,
  verifyToken,
  verifyEd25519Certificate,
} = require('./security');
const { ChaosStore } = require('./store');
const {
  registerService,
  listServices,
  computeBlastRadius,
  createFreezeWindow,
} = require('./topology-engine');
const {
  createScenario,
  createGameDay,
  evaluatePreFlightSafetyGate,
  startGameDay,
  ingestTelemetrySample,
  abortGameDay,
  completeGameDay,
  activateGlobalKillSwitch,
  releaseGlobalKillSwitch,
  createActionItem,
  resolveActionItem,
} = require('./gameday-engine');
const {
  requestBlastRadiusWaiver,
  decideBlastRadiusWaiver,
  evaluateResilienceGate,
} = require('./gate-engine');
const {
  computeWorkspaceReadiness,
  runResilienceSweep,
  issueWorkspacePostureCertificate,
} = require('./radar-engine');
const {
  storeVaultDocument,
  decryptVaultDocument,
  rotateVaultKey,
} = require('./vault-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  deliverToHook,
  emitWebhookEvent,
} = require('./webhook-engine');
const { SseHub } = require('./sse-hub');
const {
  exportGameDaysCsv,
  exportServicesCsv,
  exportFindingsCsv,
  exportAuditCsv,
  renderRunbookYaml,
  renderGameDayReportA4Html,
  renderExecutiveResiliencePackA4Html,
} = require('./exporters');
const { seedDemoWorkspace } = require('./seed');

const STRICT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
const PRINT_DOC_CSP =
  "default-src 'self'; script-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'";

const ALL_ROLES = ['admin', 'sre_lead', 'security_lead', 'chaos_engineer', 'auditor', 'observer'];
const MAX_BODY_BYTES = 1024 * 1024;
const PUBLIC_DIR = path.join(__dirname, '..', 'public');

function makeError(status, code, message, extra = {}) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  err.error = message;
  Object.assign(err, extra);
  return err;
}

function baseSecurityHeaders(csp = STRICT_CSP, extra = {}) {
  return {
    'Content-Security-Policy': csp,
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Cache-Control': 'no-store',
    ...extra,
  };
}

function sendJson(res, status, data, extraHeaders = {}) {
  const payload = JSON.stringify(data);
  res.writeHead(
    status,
    baseSecurityHeaders(STRICT_CSP, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': Buffer.byteLength(payload),
      ...extraHeaders,
    })
  );
  res.end(payload);
}

function sendText(res, status, body, contentType, csp = STRICT_CSP, extraHeaders = {}) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8');
  res.writeHead(
    status,
    baseSecurityHeaders(csp, {
      'Content-Type': contentType,
      'Content-Length': buf.length,
      ...extraHeaders,
    })
  );
  res.end(buf);
}

function serveStaticAsset(res, filename, contentType, extraHeaders = {}) {
  const fullPath = path.join(PUBLIC_DIR, filename);
  if (!fs.existsSync(fullPath)) {
    return sendJson(res, 404, {
      error: `Static asset "${filename}" not found`,
      code: 'ASSET_NOT_FOUND',
    });
  }
  const content = fs.readFileSync(fullPath);
  res.writeHead(
    200,
    baseSecurityHeaders(STRICT_CSP, {
      'Content-Type': contentType,
      'Content-Length': content.length,
      'Cache-Control': 'no-cache',
      ...extraHeaders,
    })
  );
  res.end(content);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let tooLarge = false;

    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        tooLarge = true;
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (tooLarge) {
        return reject(makeError(413, 'PAYLOAD_TOO_LARGE', 'Request payload exceeds 1MB limit'));
      }
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        return resolve({});
      }
      try {
        const parsed = JSON.parse(raw);
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return reject(makeError(400, 'INVALID_JSON', 'Request body must be a JSON object'));
        }
        return resolve(sanitizeObject(parsed));
      } catch {
        return reject(makeError(400, 'INVALID_JSON', 'Malformed JSON request body'));
      }
    });

    req.on('error', () => {
      reject(makeError(400, 'STREAM_ERROR', 'Failed to read request stream'));
    });
  });
}

function extractApiKey(req, urlObj) {
  const headerKey = req.headers['x-api-key'];
  if (typeof headerKey === 'string' && headerKey.trim()) {
    return headerKey.trim();
  }
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.toLowerCase().startsWith('bearer ')) {
    return authHeader.slice(7).trim();
  }
  const queryKey = urlObj.searchParams.get('apiKey') || urlObj.searchParams.get('key');
  if (queryKey && queryKey.trim()) {
    return queryKey.trim();
  }
  return '';
}

function authenticateRequest(store, req, urlObj) {
  const rawKey = extractApiKey(req, urlObj);
  if (!rawKey) {
    throw makeError(401, 'UNAUTHORIZED', 'API key is required (x-api-key header)');
  }
  const record = store.findApiKey(rawKey);
  if (!record) {
    throw makeError(401, 'INVALID_API_KEY', 'Invalid or inactive API key');
  }
  return {
    id: record.id,
    name: record.name,
    role: record.role,
    email: record.email,
    allowedServiceSlugs: Array.isArray(record.allowedServiceSlugs)
      ? record.allowedServiceSlugs
      : [],
  };
}

function requireRole(auth, allowedRoles) {
  if (!allowedRoles.includes(auth.role)) {
    throw makeError(
      403,
      'FORBIDDEN',
      `Role "${auth.role}" is not permitted to perform this operation`
    );
  }
}

function isServiceAllowed(auth, serviceSlug) {
  if (!auth || !Array.isArray(auth.allowedServiceSlugs) || auth.allowedServiceSlugs.length === 0) {
    return true;
  }
  if (!serviceSlug) return false;
  return auth.allowedServiceSlugs.includes(normalizeSlug(serviceSlug));
}

function assertServiceScope(auth, serviceSlug) {
  if (!isServiceAllowed(auth, serviceSlug)) {
    throw makeError(
      403,
      'SERVICE_SCOPE_FORBIDDEN',
      `API key is not authorized for service "${serviceSlug}"`
    );
  }
}

function sanitizeWorkspace(workspace) {
  if (!workspace || typeof workspace !== 'object') return {};
  const copy = { ...workspace };
  delete copy.portalSigningSecret;
  return copy;
}

function sanitizePortal(portal) {
  if (!portal || typeof portal !== 'object') return null;
  return {
    id: portal.id,
    jti: portal.jti,
    label: portal.label,
    auditorEmail: portal.auditorEmail,
    serviceSlug: portal.serviceSlug,
    expiresAt: portal.expiresAt,
    revoked: Boolean(portal.revoked),
    revokedAt: portal.revokedAt || null,
    createdBy: portal.createdBy,
    createdAt: portal.createdAt,
  };
}

function sanitizeApiKey(record) {
  return {
    id: record.id,
    name: record.name,
    role: record.role,
    email: record.email,
    prefix: record.prefix,
    keyPreview: record.keyPreview,
    allowedServiceSlugs: record.allowedServiceSlugs || [],
    active: record.active !== false,
    createdBy: record.createdBy,
    createdAt: record.createdAt,
  };
}

function sanitizeWebhook(hook) {
  return {
    id: hook.id,
    name: hook.name,
    url: hook.url,
    events: hook.events,
    active: hook.active !== false,
    secretPreview: hook.secret ? `${hook.secret.slice(0, 12)}...${hook.secret.slice(-4)}` : null,
    hasPreviousSecret: Boolean(hook.previousSecret),
    createdBy: hook.createdBy,
    createdAt: hook.createdAt,
    rotatedAt: hook.rotatedAt || null,
    lastDeliveryAt: hook.lastDeliveryAt || null,
    lastStatus: hook.lastStatus || null,
  };
}

function verifyPortalCredentials(store, token, pin) {
  if (!token || !pin) {
    throw makeError(401, 'PORTAL_CREDENTIALS_REQUIRED', 'Portal token and PIN are required');
  }

  const verification = verifyToken(String(token), store.state.workspace.portalSigningSecret, {
    expectedTyp: 'CFEP1',
    revokedJtis: store.state.revokedJtis,
  });

  if (!verification.valid) {
    const status = verification.code === 'TOKEN_REVOKED' ? 403 : 401;
    throw makeError(status, verification.code || 'INVALID_PORTAL_TOKEN', verification.error);
  }

  const portalId = verification.payload && verification.payload.portalId;
  const portal = store.state.portals.find((p) => p.id === portalId);
  if (!portal) {
    throw makeError(404, 'PORTAL_NOT_FOUND', 'Auditor portal session not found');
  }
  if (portal.revoked) {
    throw makeError(403, 'PORTAL_REVOKED', 'Auditor portal has been revoked');
  }

  const pinOk = verifyPin(String(pin), portal.pinHash);
  if (!pinOk) {
    throw makeError(401, 'INVALID_PORTAL_PIN', 'Invalid auditor portal PIN');
  }

  return { portal, claims: verification.payload };
}

function buildPortalScopedData(store, portal) {
  const scopeSlug = normalizeSlug(portal.serviceSlug);
  const service = store.state.services.find((s) => s.slug === scopeSlug) || null;
  const gameDays = store.state.gameDays.filter((gd) => gd.serviceSlug === scopeSlug);
  const actionItems = store.state.actionItems.filter((a) => a.serviceSlug === scopeSlug);
  const waivers = store.state.waivers.filter((w) => w.serviceSlug === scopeSlug);
  const certificates = store.state.certificates.filter(
    (c) => c && c.payload && c.payload.serviceSlug === scopeSlug
  );
  const observations = gameDays.flatMap((gd) =>
    (gd.auditorObservations || []).map((obs) => ({
      ...obs,
      gameDayId: gd.id,
      referenceCode: gd.referenceCode,
    }))
  );
  const auditCheck = store.verifyAuditChain();

  return {
    workspaceName: store.state.workspace.name,
    organizationName: store.state.workspace.organizationName,
    doraTier: store.state.workspace.doraTier,
    serviceSlug: scopeSlug,
    service,
    gameDays,
    actionItems,
    waivers,
    certificates,
    observations,
    auditIntegrity: {
      valid: auditCheck.valid,
      totalEntries: auditCheck.total,
    },
  };
}

function createChaosForgeServer(options = {}) {
  const port = options.port !== undefined ? Number(options.port) : 4051;
  const dataFile = options.dataFile || null;
  const allowLocalTestWebhooks = Boolean(options.allowLocalTestWebhooks);
  const shouldSeed = options.seedDemo !== false;

  const store = new ChaosStore(dataFile, { workspaceName: options.workspaceName });
  const seedResult = shouldSeed ? seedDemoWorkspace(store) : { seeded: false, keys: {}, demoPortal: null };
  const sseHub = new SseHub();

  const notifyEvent = (eventName, payload) => {
    sseHub.broadcast(eventName, payload);
    emitWebhookEvent(store, eventName, payload, { allowLocalTestWebhooks }).catch(() => {
      // Webhook delivery failures are already recorded in store.state.webhookDeliveries.
    });
  };

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();

    try {
      // CORS preflight for public widget endpoints
      if (
        method === 'OPTIONS' &&
        (pathname === '/widget.js' || pathname === '/api/v1/public/widget-data')
      ) {
        res.writeHead(
          204,
          baseSecurityHeaders(STRICT_CSP, {
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Methods': 'GET, OPTIONS',
            'Access-Control-Allow-Headers': 'Content-Type',
          })
        );
        return res.end();
      }

      // ── Public Health, JWKS & Widget Data ────────────────────────────────────
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          ok: true,
          status: 'healthy',
          service: 'chaosforge',
          version: '1.0.0',
          uptimeSeconds: Math.round(process.uptime()),
          globalKillSwitchActive: Boolean(store.state.workspace.globalKillSwitchActive),
          sseClients: sseHub.clientCount(),
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, store.getJwks());
      }

      if (method === 'GET' && pathname === '/api/v1/public/widget-data') {
        const readiness = computeWorkspaceReadiness(store);
        const audit = store.verifyAuditChain();
        return sendJson(
          res,
          200,
          {
            workspaceName: readiness.workspaceName,
            organizationName: readiness.organizationName,
            doraTier: readiness.doraTier,
            readinessScore: readiness.readinessScore,
            grade: readiness.grade,
            globalKillSwitchActive: readiness.globalKillSwitchActive,
            metrics: readiness.metrics,
            doraControlsStatus: readiness.doraControlsStatus,
            auditChainValid: audit.valid,
            evaluatedAt: readiness.evaluatedAt,
          },
          { 'Access-Control-Allow-Origin': '*' }
        );
      }

      // ── Static Frontend Assets ───────────────────────────────────────────────
      if (method === 'GET' && pathname === '/') {
        return serveStaticAsset(res, 'index.html', 'text/html; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/portal') {
        return serveStaticAsset(res, 'portal.html', 'text/html; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/app.js') {
        return serveStaticAsset(res, 'app.js', 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/portal.js') {
        return serveStaticAsset(res, 'portal.js', 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/widget.js') {
        return serveStaticAsset(res, 'widget.js', 'application/javascript; charset=utf-8', {
          'Access-Control-Allow-Origin': '*',
        });
      }
      if (method === 'GET' && pathname === '/styles.css') {
        return serveStaticAsset(res, 'styles.css', 'text/css; charset=utf-8');
      }

      // ── External PIN-Gated Auditor Portal Endpoints (No API Key) ─────────────
      if (method === 'POST' && pathname === '/api/v1/portal/unlock') {
        const body = await readJsonBody(req);
        const { portal } = verifyPortalCredentials(store, body.token, body.pin);
        store.appendAudit('AUDITOR_PORTAL_UNLOCKED', portal.auditorEmail, {
          portalId: portal.id,
          serviceSlug: portal.serviceSlug,
        });
        return sendJson(res, 200, {
          unlocked: true,
          portal: sanitizePortal(portal),
          data: buildPortalScopedData(store, portal),
        });
      }

      if (method === 'GET' && pathname === '/api/v1/portal/view') {
        const token = req.headers['x-portal-token'] || urlObj.searchParams.get('token');
        const pin = req.headers['x-portal-pin'] || urlObj.searchParams.get('pin');
        const { portal } = verifyPortalCredentials(store, token, pin);
        return sendJson(res, 200, {
          portal: sanitizePortal(portal),
          data: buildPortalScopedData(store, portal),
        });
      }

      if (method === 'POST' && pathname === '/api/v1/portal/observations') {
        const body = await readJsonBody(req);
        const token =
          req.headers['x-portal-token'] || urlObj.searchParams.get('token') || body.token;
        const pin = req.headers['x-portal-pin'] || urlObj.searchParams.get('pin') || body.pin;
        const { portal } = verifyPortalCredentials(store, token, pin);

        const note = String(body.note || body.observation || body.comment || '').trim();
        if (!note) {
          throw makeError(400, 'INVALID_OBSERVATION', 'Observation note is required');
        }

        const scopedGameDays = store.state.gameDays.filter(
          (g) => g.serviceSlug === normalizeSlug(portal.serviceSlug)
        );
        let targetGd = null;
        if (body.gameDayId) {
          const found = store.state.gameDays.find((g) => g.id === body.gameDayId);
          if (!found) {
            throw makeError(404, 'GAMEDAY_NOT_FOUND', `GameDay "${body.gameDayId}" not found`);
          }
          if (found.serviceSlug !== normalizeSlug(portal.serviceSlug)) {
            throw makeError(
              403,
              'PORTAL_SCOPE_VIOLATION',
              'Auditor portal is restricted to its assigned service scope'
            );
          }
          targetGd = found;
        } else {
          targetGd = scopedGameDays[scopedGameDays.length - 1] || null;
        }

        if (!targetGd) {
          throw makeError(
            404,
            'GAMEDAY_NOT_FOUND',
            'No GameDay exists within this portal service scope'
          );
        }

        const observation = {
          id: randomId('obs', 8),
          portalId: portal.id,
          gameDayId: targetGd.id,
          serviceSlug: targetGd.serviceSlug,
          auditorEmail: portal.auditorEmail,
          severity: String(body.severity || 'info').toLowerCase(),
          note,
          createdAt: new Date().toISOString(),
        };

        if (!Array.isArray(targetGd.auditorObservations)) {
          targetGd.auditorObservations = [];
        }
        targetGd.auditorObservations.push(observation);
        store.appendAudit('AUDITOR_OBSERVATION_RECORDED', portal.auditorEmail, {
          portalId: portal.id,
          observationId: observation.id,
          gameDayId: targetGd.id,
          serviceSlug: targetGd.serviceSlug,
        });
        store.save();

        notifyEvent('portal.observation', {
          portalId: portal.id,
          gameDayId: targetGd.id,
          serviceSlug: targetGd.serviceSlug,
          observationId: observation.id,
        });

        return sendJson(res, 201, { observation, gameDayId: targetGd.id });
      }

      if (method === 'GET' && pathname === '/api/v1/portal/report.html') {
        const token = req.headers['x-portal-token'] || urlObj.searchParams.get('token');
        const pin = req.headers['x-portal-pin'] || urlObj.searchParams.get('pin');
        const { portal } = verifyPortalCredentials(store, token, pin);
        const scopeSlug = normalizeSlug(portal.serviceSlug);
        const requestedGdId = urlObj.searchParams.get('gameDayId');

        let targetGd = null;
        if (requestedGdId) {
          const gd = store.state.gameDays.find((g) => g.id === requestedGdId);
          if (!gd) {
            throw makeError(404, 'GAMEDAY_NOT_FOUND', `GameDay "${requestedGdId}" not found`);
          }
          if (gd.serviceSlug !== scopeSlug) {
            throw makeError(
              403,
              'PORTAL_SCOPE_VIOLATION',
              'Auditor portal is restricted to its assigned service scope'
            );
          }
          targetGd = gd;
        } else {
          const scopedGds = store.state.gameDays.filter((g) => g.serviceSlug === scopeSlug);
          targetGd =
            scopedGds.find((g) => g.status === 'completed') ||
            scopedGds[scopedGds.length - 1] ||
            null;
        }

        if (!targetGd) {
          throw makeError(
            404,
            'GAMEDAY_NOT_FOUND',
            `No GameDay report available for "${scopeSlug}"`
          );
        }

        const html = renderGameDayReportA4Html(store, targetGd);
        return sendText(res, 200, html, 'text/html; charset=utf-8', PRINT_DOC_CSP);
      }

      // ── Authenticated /api/v1/* Routes ───────────────────────────────────────
      if (!pathname.startsWith('/api/v1/')) {
        return sendJson(res, 404, { error: 'Route not found', code: 'NOT_FOUND' });
      }

      const auth = authenticateRequest(store, req, urlObj);

      // SSE Stream
      if (method === 'GET' && pathname === '/api/v1/events/stream') {
        requireRole(auth, ALL_ROLES);
        sseHub.addClient(req, res, {
          role: auth.role,
          email: auth.email,
          allowedServiceSlugs: auth.allowedServiceSlugs,
        });
        return;
      }

      // Workspace & Overview
      if (method === 'GET' && pathname === '/api/v1/workspace') {
        requireRole(auth, ALL_ROLES);
        return sendJson(res, 200, { workspace: sanitizeWorkspace(store.state.workspace) });
      }

      if (method === 'GET' && pathname === '/api/v1/overview') {
        requireRole(auth, ALL_ROLES);
        const readiness = computeWorkspaceReadiness(store);
        const auditChain = store.verifyAuditChain();
        const isScoped = auth.allowedServiceSlugs.length > 0;
        const filteredReadiness = isScoped
          ? {
              ...readiness,
              services: readiness.services.filter((s) => isServiceAllowed(auth, s.serviceSlug)),
              alerts: readiness.alerts.filter(
                (a) => !a.serviceSlug || isServiceAllowed(auth, a.serviceSlug)
              ),
            }
          : readiness;
        return sendJson(res, 200, {
          ...filteredReadiness,
          workspace: sanitizeWorkspace(store.state.workspace),
          auditChain,
          actor: { id: auth.id, name: auth.name, role: auth.role, email: auth.email },
        });
      }

      if (method === 'POST' && pathname === '/api/v1/sweep') {
        requireRole(auth, ['admin', 'sre_lead']);
        const body = await readJsonBody(req);
        const result = runResilienceSweep(store, body, auth);
        notifyEvent('resilience.sweep', {
          sweptAt: result.sweptAt,
          readinessScore: result.readiness.readinessScore,
          newAlertsCount: result.newAlerts.length,
          suppressedCount: result.suppressedCount,
        });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/v1/posture/certify') {
        requireRole(auth, ['admin', 'sre_lead', 'security_lead']);
        await readJsonBody(req);
        const result = issueWorkspacePostureCertificate(store, auth);
        notifyEvent('posture.certified', {
          certId: result.certificate.certId,
          readinessScore: result.readiness.readinessScore,
          grade: result.readiness.grade,
        });
        return sendJson(res, 201, result);
      }

      if (method === 'POST' && pathname === '/api/v1/kill-switch') {
        const body = await readJsonBody(req);
        const actionStr = String(body.action || '').toLowerCase();
        const activate =
          actionStr === 'activate'
            ? true
            : actionStr === 'release'
              ? false
              : body.active !== undefined
                ? Boolean(body.active)
                : !store.state.workspace.globalKillSwitchActive;

        if (activate) {
          requireRole(auth, ['admin', 'sre_lead', 'security_lead']);
          const result = activateGlobalKillSwitch(store, body, auth);
          notifyEvent('kill_switch.activated', {
            reason: result.reason,
            abortedCount: result.abortedGameDays.length,
          });
          return sendJson(res, 200, result);
        }

        requireRole(auth, ['admin', 'sre_lead']);
        const result = releaseGlobalKillSwitch(store, body, auth);
        notifyEvent('kill_switch.released', { reason: result.reason });
        return sendJson(res, 200, result);
      }

      // Services & Blast Radius
      if (method === 'GET' && pathname === '/api/v1/services') {
        requireRole(auth, ALL_ROLES);
        const all = listServices(store, {
          tier: urlObj.searchParams.get('tier'),
          environment: urlObj.searchParams.get('environment'),
          ownerTeam: urlObj.searchParams.get('ownerTeam'),
          search: urlObj.searchParams.get('search'),
        });
        const services = all.filter((s) => isServiceAllowed(auth, s.slug));
        return sendJson(res, 200, { services, count: services.length });
      }

      if (method === 'POST' && pathname === '/api/v1/services') {
        requireRole(auth, ['admin', 'sre_lead', 'chaos_engineer']);
        const body = await readJsonBody(req);
        const targetSlug = normalizeSlug(body.slug || body.name || '');
        if (auth.allowedServiceSlugs.length > 0 && targetSlug) {
          assertServiceScope(auth, targetSlug);
        }
        const service = registerService(store, body, auth);
        notifyEvent('service.registered', {
          serviceId: service.id,
          slug: service.slug,
          tier: service.tier,
          environment: service.environment,
        });
        return sendJson(res, 201, { service });
      }

      const blastMatch = pathname.match(/^\/api\/v1\/services\/([^/]+)\/blast-radius$/);
      if (method === 'GET' && blastMatch) {
        requireRole(auth, ALL_ROLES);
        const slug = decodeURIComponent(blastMatch[1]);
        assertServiceScope(auth, slug);
        const injectedPct = Number(urlObj.searchParams.get('injectedPct') || 100);
        const blastRadius = computeBlastRadius(store, slug, injectedPct);
        return sendJson(res, 200, { ...blastRadius, blastRadius });
      }

      // Freeze Windows
      if (method === 'GET' && pathname === '/api/v1/freeze-windows') {
        requireRole(auth, ALL_ROLES);
        return sendJson(res, 200, {
          freezeWindows: store.state.freezeWindows,
          count: store.state.freezeWindows.length,
        });
      }

      if (method === 'POST' && pathname === '/api/v1/freeze-windows') {
        requireRole(auth, ['admin', 'sre_lead', 'chaos_engineer']);
        const body = await readJsonBody(req);
        const freezeWindow = createFreezeWindow(store, body, auth);
        notifyEvent('freeze_window.created', {
          id: freezeWindow.id,
          name: freezeWindow.name,
          environment: freezeWindow.environment,
        });
        return sendJson(res, 201, { freezeWindow });
      }

      // Scenarios
      if (method === 'GET' && pathname === '/api/v1/scenarios') {
        requireRole(auth, ALL_ROLES);
        return sendJson(res, 200, {
          scenarios: store.state.scenarios,
          count: store.state.scenarios.length,
        });
      }

      if (method === 'POST' && pathname === '/api/v1/scenarios') {
        requireRole(auth, ['admin', 'sre_lead', 'chaos_engineer']);
        const body = await readJsonBody(req);
        const scenario = createScenario(store, body, auth);
        return sendJson(res, 201, { scenario });
      }

      // GameDays
      if (method === 'GET' && pathname === '/api/v1/gamedays') {
        requireRole(auth, ALL_ROLES);
        let list = store.state.gameDays.filter((g) => isServiceAllowed(auth, g.serviceSlug));
        const statusFilter = urlObj.searchParams.get('status');
        const serviceFilter = urlObj.searchParams.get('serviceSlug');
        if (statusFilter) {
          list = list.filter((g) => g.status === statusFilter.toLowerCase());
        }
        if (serviceFilter) {
          list = list.filter((g) => g.serviceSlug === normalizeSlug(serviceFilter));
        }
        return sendJson(res, 200, { gameDays: list, count: list.length });
      }

      if (method === 'POST' && pathname === '/api/v1/gamedays') {
        requireRole(auth, ['admin', 'sre_lead', 'chaos_engineer']);
        const body = await readJsonBody(req);
        if (body.serviceSlug) {
          assertServiceScope(auth, body.serviceSlug);
        }
        const gameDay = createGameDay(store, body, auth);
        notifyEvent('gameday.created', {
          gameDayId: gameDay.id,
          referenceCode: gameDay.referenceCode,
          serviceSlug: gameDay.serviceSlug,
          faultType: gameDay.faultType,
        });
        return sendJson(res, 201, { gameDay });
      }

      const gdActionMatch = pathname.match(
        /^\/api\/v1\/gamedays\/([^/]+)(?:\/(preflight|start|telemetry|abort|complete|runbook\.yaml|report\.html))?$/
      );
      if (gdActionMatch) {
        const gdId = decodeURIComponent(gdActionMatch[1]);
        const subAction = gdActionMatch[2] || '';
        const existingGd = store.state.gameDays.find((g) => g.id === gdId);
        if (!existingGd) {
          throw makeError(404, 'GAMEDAY_NOT_FOUND', `GameDay "${gdId}" not found`);
        }
        assertServiceScope(auth, existingGd.serviceSlug);

        if (method === 'GET' && !subAction) {
          requireRole(auth, ALL_ROLES);
          return sendJson(res, 200, { gameDay: existingGd });
        }

        if (method === 'GET' && subAction === 'runbook.yaml') {
          requireRole(auth, ALL_ROLES);
          const svc = store.state.services.find((s) => s.slug === existingGd.serviceSlug) || null;
          const yaml = renderRunbookYaml(existingGd, svc);
          return sendText(res, 200, yaml, 'application/yaml; charset=utf-8', STRICT_CSP, {
            'Content-Disposition': `inline; filename="${existingGd.referenceCode || existingGd.id}.yaml"`,
          });
        }

        if (method === 'GET' && subAction === 'report.html') {
          requireRole(auth, ALL_ROLES);
          const html = renderGameDayReportA4Html(store, existingGd);
          return sendText(res, 200, html, 'text/html; charset=utf-8', PRINT_DOC_CSP);
        }

        if (method === 'POST' && subAction === 'preflight') {
          requireRole(auth, ['admin', 'sre_lead', 'security_lead', 'chaos_engineer', 'auditor']);
          const body = await readJsonBody(req);
          const gate = evaluatePreFlightSafetyGate(store, gdId, body);
          return sendJson(res, 200, gate);
        }

        if (method === 'POST' && subAction === 'start') {
          requireRole(auth, ['admin', 'sre_lead']);
          const body = await readJsonBody(req);
          const result = startGameDay(store, gdId, body, auth);
          notifyEvent('gameday.started', {
            gameDayId: result.gameDay.id,
            referenceCode: result.gameDay.referenceCode,
            serviceSlug: result.gameDay.serviceSlug,
          });
          return sendJson(res, 200, result);
        }

        if (method === 'POST' && subAction === 'telemetry') {
          requireRole(auth, ['admin', 'sre_lead', 'chaos_engineer']);
          const body = await readJsonBody(req);
          const result = ingestTelemetrySample(store, gdId, body, auth);
          notifyEvent(result.autoAborted ? 'gameday.aborted' : 'gameday.telemetry', {
            gameDayId: gdId,
            serviceSlug: existingGd.serviceSlug,
            autoAborted: result.autoAborted,
            breachedGuardrails: result.breachedGuardrails,
            sample: result.sample,
          });
          return sendJson(res, 200, result);
        }

        if (method === 'POST' && subAction === 'abort') {
          requireRole(auth, ['admin', 'sre_lead', 'security_lead']);
          const body = await readJsonBody(req);
          const result = abortGameDay(store, gdId, body, auth);
          notifyEvent('gameday.aborted', {
            gameDayId: result.gameDay.id,
            serviceSlug: result.gameDay.serviceSlug,
            abortTrigger: result.gameDay.abortTrigger,
            certId: result.certificate.certId,
          });
          return sendJson(res, 200, result);
        }

        if (method === 'POST' && subAction === 'complete') {
          requireRole(auth, ['admin', 'sre_lead']);
          const body = await readJsonBody(req);
          const result = completeGameDay(store, gdId, body, auth);
          notifyEvent('gameday.completed', {
            gameDayId: result.gameDay.id,
            serviceSlug: result.gameDay.serviceSlug,
            mttdSeconds: result.gameDay.mttdSeconds,
            mttrSeconds: result.gameDay.mttrSeconds,
            certId: result.certificate.certId,
          });
          return sendJson(res, 200, result);
        }
      }

      // Action Items / Resilience Findings
      if (method === 'GET' && pathname === '/api/v1/action-items') {
        requireRole(auth, ALL_ROLES);
        let items = store.state.actionItems.filter(
          (a) => !a.serviceSlug || isServiceAllowed(auth, a.serviceSlug)
        );
        const statusFilter = urlObj.searchParams.get('status');
        const serviceFilter = urlObj.searchParams.get('serviceSlug');
        if (statusFilter) {
          items = items.filter((a) => a.status === statusFilter.toLowerCase());
        }
        if (serviceFilter) {
          items = items.filter((a) => a.serviceSlug === normalizeSlug(serviceFilter));
        }
        return sendJson(res, 200, { actionItems: items, count: items.length });
      }

      if (method === 'POST' && pathname === '/api/v1/action-items') {
        requireRole(auth, ['admin', 'sre_lead', 'security_lead', 'chaos_engineer']);
        const body = await readJsonBody(req);
        if (body.serviceSlug) {
          assertServiceScope(auth, body.serviceSlug);
        }
        const actionItem = createActionItem(store, body, auth);
        notifyEvent('action_item.created', {
          actionItemId: actionItem.id,
          serviceSlug: actionItem.serviceSlug,
          severity: actionItem.severity,
        });
        return sendJson(res, 201, { actionItem });
      }

      const resolveMatch = pathname.match(/^\/api\/v1\/action-items\/([^/]+)\/resolve$/);
      if (method === 'POST' && resolveMatch) {
        requireRole(auth, ['admin', 'sre_lead', 'security_lead', 'chaos_engineer']);
        const itemId = decodeURIComponent(resolveMatch[1]);
        const existing = store.state.actionItems.find((a) => a.id === itemId);
        if (!existing) {
          throw makeError(404, 'ACTION_ITEM_NOT_FOUND', `Action item "${itemId}" not found`);
        }
        if (existing.serviceSlug) {
          assertServiceScope(auth, existing.serviceSlug);
        }
        const body = await readJsonBody(req);
        const actionItem = resolveActionItem(store, itemId, body, auth);
        notifyEvent('action_item.resolved', {
          actionItemId: actionItem.id,
          serviceSlug: actionItem.serviceSlug,
        });
        return sendJson(res, 200, { actionItem });
      }

      // Dual-Control Blast-Radius Waivers
      if (method === 'GET' && pathname === '/api/v1/waivers') {
        requireRole(auth, ALL_ROLES);
        let waivers = store.state.waivers.filter((w) => isServiceAllowed(auth, w.serviceSlug));
        const statusFilter = urlObj.searchParams.get('status');
        if (statusFilter) {
          waivers = waivers.filter((w) => w.status === statusFilter.toLowerCase());
        }
        return sendJson(res, 200, { waivers, count: waivers.length });
      }

      if (method === 'POST' && pathname === '/api/v1/waivers') {
        requireRole(auth, ['admin', 'sre_lead', 'security_lead', 'chaos_engineer']);
        const body = await readJsonBody(req);
        const linkedGd = store.state.gameDays.find((g) => g.id === body.gameDayId);
        if (linkedGd) {
          assertServiceScope(auth, linkedGd.serviceSlug);
        }
        const waiver = requestBlastRadiusWaiver(store, body, auth);
        notifyEvent('waiver.requested', {
          waiverId: waiver.id,
          gameDayId: waiver.gameDayId,
          serviceSlug: waiver.serviceSlug,
        });
        return sendJson(res, 201, { waiver });
      }

      const waiverDecideMatch = pathname.match(/^\/api\/v1\/waivers\/([^/]+)\/decide$/);
      if (method === 'POST' && waiverDecideMatch) {
        requireRole(auth, ['admin', 'security_lead', 'sre_lead']);
        const waiverId = decodeURIComponent(waiverDecideMatch[1]);
        const existingWaiver = store.state.waivers.find((w) => w.id === waiverId);
        if (!existingWaiver) {
          throw makeError(404, 'WAIVER_NOT_FOUND', `Waiver "${waiverId}" not found`);
        }
        assertServiceScope(auth, existingWaiver.serviceSlug);
        const body = await readJsonBody(req);
        const result = decideBlastRadiusWaiver(store, waiverId, body, auth);
        notifyEvent('waiver.decided', {
          waiverId: result.waiver.id,
          gameDayId: result.waiver.gameDayId,
          status: result.waiver.status,
          certId: result.certificate ? result.certificate.certId : null,
        });
        return sendJson(res, 200, result);
      }

      // Resilience Compliance Gate
      if (method === 'POST' && pathname === '/api/v1/gates/resilience') {
        requireRole(auth, ALL_ROLES);
        const body = await readJsonBody(req);
        if (body.serviceSlug) {
          assertServiceScope(auth, body.serviceSlug);
        }
        const evaluation = evaluateResilienceGate(store, body, auth);
        return sendJson(res, 200, evaluation);
      }

      // AES-256-GCM Encrypted Evidence Vault
      if (method === 'GET' && pathname === '/api/v1/vault/documents') {
        requireRole(auth, ['admin', 'sre_lead', 'security_lead', 'auditor']);
        const docs = store.state.vaultDocuments.filter(
          (d) => d.scopeRef === 'workspace' || isServiceAllowed(auth, d.scopeRef)
        );
        return sendJson(res, 200, {
          documents: docs,
          activeKeyId: store.state.vaultKeys ? store.state.vaultKeys.activeKeyId : null,
          count: docs.length,
        });
      }

      if (method === 'POST' && pathname === '/api/v1/vault/documents') {
        requireRole(auth, ['admin', 'sre_lead', 'security_lead']);
        const body = await readJsonBody(req);
        if (body.scopeRef && body.scopeRef !== 'workspace') {
          assertServiceScope(auth, body.scopeRef);
        }
        const document = storeVaultDocument(store, body, auth);
        return sendJson(res, 201, { document });
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/v1\/vault\/documents\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        requireRole(auth, ['admin', 'sre_lead', 'security_lead', 'auditor']);
        const docId = decodeURIComponent(vaultDecryptMatch[1]);
        const targetDoc = store.state.vaultDocuments.find((d) => d.id === docId);
        if (!targetDoc) {
          throw makeError(404, 'VAULT_DOCUMENT_NOT_FOUND', `Vault document "${docId}" not found`);
        }
        if (targetDoc.scopeRef && targetDoc.scopeRef !== 'workspace') {
          assertServiceScope(auth, targetDoc.scopeRef);
        }
        const document = decryptVaultDocument(store, docId, auth);
        return sendJson(res, 200, { document });
      }

      if (method === 'POST' && pathname === '/api/v1/vault/rotate-key') {
        requireRole(auth, ['admin']);
        const result = rotateVaultKey(store, auth);
        notifyEvent('vault.key_rotated', result);
        return sendJson(res, 200, result);
      }

      // Portals Management
      if (method === 'GET' && pathname === '/api/v1/portals') {
        requireRole(auth, ['admin', 'sre_lead', 'security_lead', 'auditor']);
        const portals = store.state.portals
          .filter((p) => isServiceAllowed(auth, p.serviceSlug))
          .map(sanitizePortal);
        return sendJson(res, 200, { portals, count: portals.length });
      }

      if (method === 'POST' && pathname === '/api/v1/portals') {
        requireRole(auth, ['admin', 'sre_lead', 'security_lead']);
        const body = await readJsonBody(req);
        const serviceSlug = normalizeSlug(body.serviceSlug || '');
        const svc = store.state.services.find((s) => s.slug === serviceSlug);
        if (!svc) {
          throw makeError(404, 'SERVICE_NOT_FOUND', `Service "${body.serviceSlug}" not found`);
        }
        assertServiceScope(auth, serviceSlug);

        const pin =
          body.pin !== undefined && String(body.pin).trim()
            ? String(body.pin).trim()
            : String(crypto.randomInt(100000, 999999));
        if (pin.length < 4) {
          throw makeError(400, 'INVALID_PIN', 'Portal PIN must be at least 4 characters');
        }

        const ttlHours = Math.max(1, Math.min(2160, Number(body.ttlHours ?? 720) || 720));
        const ttlSeconds = Math.round(ttlHours * 3600);
        const portalId = randomId('prt', 8);
        const portalJti = randomId('jti', 10);
        const label =
          String(body.label || '').trim() || `Auditor Portal — ${svc.name}`;
        const auditorEmail =
          String(body.auditorEmail || 'external.auditor@assurance.io').trim();

        const token = signToken(
          {
            portalId,
            jti: portalJti,
            serviceSlug,
            auditorEmail,
            label,
          },
          store.state.workspace.portalSigningSecret,
          { typ: 'CFEP1', ttlSeconds }
        );

        const record = {
          id: portalId,
          jti: portalJti,
          label,
          auditorEmail,
          serviceSlug,
          pinHash: hashPin(pin),
          token,
          expiresAt: new Date(Date.now() + ttlSeconds * 1000).toISOString(),
          revoked: false,
          revokedAt: null,
          createdBy: auth.email,
          createdAt: new Date().toISOString(),
        };

        store.state.portals.push(record);
        store.appendAudit('AUDITOR_PORTAL_CREATED', auth, {
          portalId: record.id,
          serviceSlug: record.serviceSlug,
          auditorEmail: record.auditorEmail,
          expiresAt: record.expiresAt,
        });
        store.save();

        return sendJson(res, 201, {
          portal: sanitizePortal(record),
          token,
          pin,
          portalUrl: `/portal?token=${encodeURIComponent(token)}`,
        });
      }

      const portalRevokeMatch = pathname.match(/^\/api\/v1\/portals\/([^/]+)\/revoke$/);
      if (method === 'POST' && portalRevokeMatch) {
        requireRole(auth, ['admin', 'sre_lead', 'security_lead']);
        const portalId = decodeURIComponent(portalRevokeMatch[1]);
        const portal = store.state.portals.find((p) => p.id === portalId);
        if (!portal) {
          throw makeError(404, 'PORTAL_NOT_FOUND', `Portal "${portalId}" not found`);
        }
        assertServiceScope(auth, portal.serviceSlug);
        const body = await readJsonBody(req);
        portal.revoked = true;
        portal.revokedAt = new Date().toISOString();
        store.revokeJti(portal.jti, body.reason || 'portal_revoked', auth);
        store.save();
        return sendJson(res, 200, { revoked: true, portal: sanitizePortal(portal) });
      }

      // Certificates & Signing Keys
      if (method === 'GET' && pathname === '/api/v1/certificates') {
        requireRole(auth, ALL_ROLES);
        let certs = store.state.certificates.filter(
          (c) =>
            !c.payload ||
            !c.payload.serviceSlug ||
            isServiceAllowed(auth, c.payload.serviceSlug)
        );
        const typFilter = urlObj.searchParams.get('typ') || urlObj.searchParams.get('type');
        if (typFilter) {
          certs = certs.filter((c) => c.typ === typFilter.toUpperCase());
        }
        return sendJson(res, 200, { certificates: certs, count: certs.length });
      }

      if (method === 'POST' && pathname === '/api/v1/certificates/verify') {
        requireRole(auth, ALL_ROLES);
        const body = await readJsonBody(req);
        const result = verifyEd25519Certificate(body.token, store.getJwks(), {
          expectedTyp: body.expectedTyp || body.type || undefined,
        });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/v1/keys/rotate-signing') {
        requireRole(auth, ['admin']);
        const result = store.rotateSigningKey(auth);
        notifyEvent('signing_key.rotated', {
          activeKid: result.activeKid,
          previousKid: result.previousKid,
        });
        return sendJson(res, 200, {
          activeKid: result.activeKid,
          previousKid: result.previousKid,
          jwks: result.jwks,
        });
      }

      // API Keys Management
      if (method === 'GET' && pathname === '/api/v1/api-keys') {
        requireRole(auth, ['admin', 'sre_lead', 'security_lead']);
        const apiKeys = store.state.apiKeys.map(sanitizeApiKey);
        return sendJson(res, 200, { apiKeys, count: apiKeys.length });
      }

      if (method === 'POST' && pathname === '/api/v1/api-keys') {
        requireRole(auth, ['admin']);
        const body = await readJsonBody(req);
        const { record, rawKey } = store.addApiKey({
          name: body.name,
          role: body.role,
          email: body.email,
          allowedServiceSlugs: body.allowedServiceSlugs || [],
          createdBy: auth,
        });
        return sendJson(res, 201, {
          apiKey: sanitizeApiKey(record),
          rawKey,
          key: rawKey,
        });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/v1/webhooks') {
        requireRole(auth, ['admin', 'sre_lead', 'security_lead']);
        return sendJson(res, 200, {
          webhooks: store.state.webhooks.map(sanitizeWebhook),
          deliveries: store.state.webhookDeliveries.slice(-50),
          count: store.state.webhooks.length,
        });
      }

      if (method === 'POST' && pathname === '/api/v1/webhooks') {
        requireRole(auth, ['admin', 'sre_lead', 'security_lead']);
        const body = await readJsonBody(req);
        const webhook = registerWebhook(store, body, auth, { allowLocalTestWebhooks });
        return sendJson(res, 201, { webhook });
      }

      const webhookRotateMatch = pathname.match(/^\/api\/v1\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && webhookRotateMatch) {
        requireRole(auth, ['admin', 'sre_lead', 'security_lead']);
        const webhookId = decodeURIComponent(webhookRotateMatch[1]);
        const rotated = rotateWebhookSecret(store, webhookId, auth);
        return sendJson(res, 200, { ...rotated, webhook: rotated });
      }

      const webhookTestMatch = pathname.match(/^\/api\/v1\/webhooks\/([^/]+)\/test$/);
      if (method === 'POST' && webhookTestMatch) {
        requireRole(auth, ['admin', 'sre_lead', 'security_lead']);
        const webhookId = decodeURIComponent(webhookTestMatch[1]);
        const hook = store.state.webhooks.find((w) => w.id === webhookId);
        if (!hook) {
          throw makeError(404, 'WEBHOOK_NOT_FOUND', `Webhook "${webhookId}" not found`);
        }
        const body = await readJsonBody(req);
        const delivery = await deliverToHook(
          store,
          hook,
          body.event || 'webhook.test',
          {
            test: true,
            triggeredBy: auth.email,
            workspaceName: store.state.workspace.name,
            ...(body.payload && typeof body.payload === 'object' ? body.payload : {}),
          },
          { allowLocalTestWebhooks }
        );
        return sendJson(res, 200, { delivery });
      }

      // Exports (CSV with UTF-8 BOM + Printable A4 HTML)
      if (method === 'GET' && pathname === '/api/v1/exports/gamedays.csv') {
        requireRole(auth, ALL_ROLES);
        const scoped = store.state.gameDays.filter((g) => isServiceAllowed(auth, g.serviceSlug));
        const csv = exportGameDaysCsv(scoped);
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', STRICT_CSP, {
          'Content-Disposition': 'attachment; filename="chaosforge-gamedays.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/v1/exports/services.csv') {
        requireRole(auth, ALL_ROLES);
        const scoped = store.state.services.filter((s) => isServiceAllowed(auth, s.slug));
        const csv = exportServicesCsv(scoped);
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', STRICT_CSP, {
          'Content-Disposition': 'attachment; filename="chaosforge-services.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/v1/exports/findings.csv') {
        requireRole(auth, ALL_ROLES);
        const scoped = store.state.actionItems.filter(
          (a) => !a.serviceSlug || isServiceAllowed(auth, a.serviceSlug)
        );
        const csv = exportFindingsCsv(scoped);
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', STRICT_CSP, {
          'Content-Disposition': 'attachment; filename="chaosforge-findings.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/v1/exports/audit.csv') {
        requireRole(auth, ALL_ROLES);
        const csv = exportAuditCsv(store);
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', STRICT_CSP, {
          'Content-Disposition': 'attachment; filename="chaosforge-audit.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/v1/exports/resilience-pack.html') {
        requireRole(auth, ALL_ROLES);
        const html = renderExecutiveResiliencePackA4Html(store);
        return sendText(res, 200, html, 'text/html; charset=utf-8', PRINT_DOC_CSP);
      }

      // Audit Chain Verification
      if (method === 'GET' && pathname === '/api/v1/audit/verify') {
        requireRole(auth, ALL_ROLES);
        const check = store.verifyAuditChain();
        return sendJson(res, 200, {
          ...check,
          recentEntries: store.state.auditLog.slice(-50),
        });
      }

      return sendJson(res, 404, { error: `Route ${method} ${pathname} not found`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = Number(err && err.status) || 500;
      const code = (err && err.code) || (status >= 500 ? 'INTERNAL_ERROR' : 'REQUEST_ERROR');
      const message = (err && (err.error || err.message)) || 'Internal server error';
      const body = { error: message, code };
      if (err && err.gate) body.gate = err.gate;
      if (err && err.evaluation) body.evaluation = err.evaluation;
      return sendJson(res, status, body);
    }
  });

  const start = (listenPort = port) =>
    new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(listenPort, '127.0.0.1', () => {
        server.removeListener('error', reject);
        const addr = server.address();
        const boundPort = typeof addr === 'object' && addr ? addr.port : listenPort;
        resolve({
          port: boundPort,
          url: `http://127.0.0.1:${boundPort}`,
          server,
        });
      });
    });

  const close = () =>
    new Promise((resolve) => {
      sseHub.closeAll();
      server.close(() => resolve());
    });

  return {
    server,
    store,
    sseHub,
    seedResult,
    start,
    close,
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT) || 4051;
  const dataFile = process.env.CHAOSFORGE_DATA_FILE || null;
  const allowLocalTestWebhooks = process.env.CHAOSFORGE_ALLOW_LOCAL_WEBHOOKS === 'true';
  const instance = createChaosForgeServer({
    port,
    dataFile,
    allowLocalTestWebhooks,
    seedDemo: true,
  });

  instance
    .start(port)
    .then(({ url }) => {
      process.stdout.write(`\nChaosForge Resilience & GameDay Platform running at ${url}\n`);
      if (instance.seedResult && instance.seedResult.seeded) {
        process.stdout.write('\nSeeded RBAC Demo Keys (AegisPay Core Infrastructure):\n');
        for (const [role, key] of Object.entries(instance.seedResult.keys)) {
          process.stdout.write(`  - ${role.padEnd(15)} : ${key}\n`);
        }
        if (instance.seedResult.demoPortal) {
          process.stdout.write(
            `\nPIN-Gated Auditor Portal (${instance.seedResult.demoPortal.serviceSlug}):\n` +
              `  - URL : ${url}${instance.seedResult.demoPortal.portalUrl}\n` +
              `  - PIN : ${instance.seedResult.demoPortal.pin}\n\n`
          );
        }
      }
    })
    .catch((err) => {
      process.stderr.write(`Failed to start ChaosForge server: ${err.message}\n`);
      process.exit(1);
    });
}

module.exports = {
  STRICT_CSP,
  PRINT_DOC_CSP,
  createChaosForgeServer,
};
