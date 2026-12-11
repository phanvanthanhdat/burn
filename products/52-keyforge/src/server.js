'use strict';

const fs = require('fs');
const http = require('http');
const path = require('path');

const {
  randomId,
  sanitizeObject,
  normalizeSlug,
  isValidSlug,
  hashPin,
  verifyPin,
  signPortalToken,
  verifyPortalToken,
  verifyCertificateWithJwks,
} = require('./security');
const { KeyForgeStore, normalizeActor } = require('./store');
const { evaluateCandidateSecret, scanTextForLeaks } = require('./scanner-engine');
const {
  enrichIdentity,
  createOwner,
  offboardOwner,
  createIdentity,
  reassignIdentityOwner,
  revokeIdentityKillSwitch,
  getBlastRadiusSummary,
  setGlobalKillSwitch,
} = require('./nhi-engine');
const {
  initiateRotation,
  verifyRotationCutover,
  completeRotation,
  abortRotation,
  requestWaiver,
  approveWaiver,
  rejectWaiver,
} = require('./rotation-engine');
const {
  computeWorkspacePosture,
  evaluateNhiGate,
  issuePostureCertificate,
} = require('./gate-engine');
const { runRadarSweep, resolveFinding } = require('./radar-engine');
const {
  storeVaultDocument,
  summarizeVaultDocument,
  decryptVaultDocument,
  rotateVaultKek,
} = require('./vault-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  deliverToWebhook,
  dispatchEventWebhooks,
  replayDelivery,
} = require('./webhook-engine');
const {
  exportIdentitiesCsvBuffer,
  exportAuditCsvBuffer,
  exportGovernanceHtmlReport,
  buildPrometheusMetrics,
  buildForensicBundle,
} = require('./exporters');
const { SseHub } = require('./sse-hub');
const { seedDemoWorkspace } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 1024 * 1024;

const STRICT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

const STATIC_MIME = Object.freeze({
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
});

function setSecurityHeaders(res, contentType = null, opts = {}) {
  if (contentType) res.setHeader('Content-Type', contentType);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', opts.cacheControl || 'no-store');
  if (!opts.allowEmbed) {
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', STRICT_CSP);
  }
}

function sendJson(res, statusCode, payload) {
  setSecurityHeaders(res, 'application/json; charset=utf-8');
  res.writeHead(statusCode);
  res.end(JSON.stringify(payload));
}

function sendError(res, statusCode, code, message, extra = {}) {
  sendJson(res, statusCode, {
    error: {
      code: String(code || 'INTERNAL_ERROR'),
      message: String(message || 'Unexpected error'),
      ...extra,
    },
  });
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        const err = new Error('Request payload exceeds 1MB limit');
        err.statusCode = 413;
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
        resolve(sanitizeObject(JSON.parse(raw)));
      } catch {
        const err = new Error('Malformed JSON request body');
        err.statusCode = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function extractBearerToken(req) {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
  if (req.headers['x-api-key']) return String(req.headers['x-api-key']).trim();
  return null;
}

function canAccessIdentity(actor, nhi) {
  if (!actor || actor.role === 'admin' || actor.role === 'security_lead' || actor.role === 'auditor') {
    return true;
  }
  if (Array.isArray(actor.allowedEnvironments) && actor.allowedEnvironments.length > 0) {
    if (!actor.allowedEnvironments.includes(nhi.environment)) return false;
  }
  if (Array.isArray(actor.allowedTeams) && actor.allowedTeams.length > 0) {
    if (!actor.allowedTeams.includes(nhi.team)) return false;
  }
  return true;
}

function isObserverLike(actor) {
  return actor && (actor.role === 'observer' || actor.role === 'auditor');
}

function requireRoles(actor, allowedRoles) {
  if (!actor) {
    const err = new Error('Authentication required');
    err.statusCode = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  if (!allowedRoles.includes(actor.role)) {
    const err = new Error(`Role "${actor.role}" is not permitted for this action`);
    err.statusCode = 403;
    err.code = 'FORBIDDEN';
    throw err;
  }
}

function sanitizePortalIdentity(store, nhi) {
  const enriched = enrichIdentity(store, nhi, { maskInternal: true });
  return {
    id: enriched.id,
    name: enriched.name,
    type: enriched.type,
    provider: enriched.provider,
    environment: enriched.environment,
    status: enriched.status,
    prefixHint: enriched.prefixHint,
    entropyBits: enriched.entropyBits,
    entropyGrade: enriched.entropyGrade,
    rotationSlaDays: enriched.rotationSlaDays,
    graceWindowHours: enriched.graceWindowHours,
    daysUntilRotationDue: enriched.daysUntilRotationDue,
    nextRotationDueAt: enriched.nextRotationDueAt,
    isOverdue: enriched.isOverdue,
    lastRotatedAt: enriched.lastRotatedAt,
    activeRotationId: enriched.activeRotationId,
  };
}

function createKeyForgeServer(options = {}) {
  const store = options.store || new KeyForgeStore(options.dataFile || null, { workspaceName: options.workspaceName });
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);
  const sseHub = new SseHub();

  let seedInfo = { seeded: false, adminToken: null, tokens: null };
  if (options.seed !== false && store.state.identities.length === 0) {
    seedInfo = seedDemoWorkspace(store);
  }

  function emitLive(eventName, payload) {
    sseHub.publish(eventName, payload);
    dispatchEventWebhooks(store, eventName, payload, { allowLocalhost: allowLocalhostWebhooks }).catch(() => {});
  }

  function resolveApiActor(req) {
    const token = extractBearerToken(req);
    if (token) {
      return store.authenticateApiKey(token);
    }
    // Optional local studio convenience ONLY when explicitly enabled in dev/studio mode
    if (options.allowUnauthenticatedStudio === true) {
      return { id: 'studio_local', name: 'Local Studio Admin', role: 'admin', prefix: 'studio' };
    }
    return null;
  }

  function serveStatic(res, fileName, opts = {}) {
    const fullPath = path.join(PUBLIC_DIR, fileName);
    if (!fs.existsSync(fullPath)) {
      return sendError(res, 404, 'NOT_FOUND', 'Static asset not found');
    }
    const ext = path.extname(fullPath);
    const body = fs.readFileSync(fullPath);
    setSecurityHeaders(res, STATIC_MIME[ext] || 'application/octet-stream', opts);
    res.writeHead(200);
    res.end(body);
  }

  const server = http.createServer(async (req, res) => {
    try {
      const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = parsedUrl.pathname;
      const method = req.method.toUpperCase();

      // ---- Public Health, JWKS, Static UI & Shadow-DOM Widget ----
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          product: 'KeyForge',
          version: '1.0.0',
          workspace: store.state.workspace.name,
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/keyforge-keys.json') {
        return sendJson(res, 200, store.getJwks());
      }

      if (method === 'GET' && pathname === '/metrics') {
        setSecurityHeaders(res, 'text/plain; version=0.0.4; charset=utf-8');
        res.writeHead(200);
        return res.end(buildPrometheusMetrics(store));
      }

      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStatic(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStatic(res, 'portal.html');
      }
      if (method === 'GET' && pathname === '/styles.css') {
        return serveStatic(res, 'styles.css');
      }
      if (method === 'GET' && pathname === '/app.js') {
        return serveStatic(res, 'app.js');
      }
      if (method === 'GET' && pathname === '/portal.js') {
        return serveStatic(res, 'portal.js');
      }

      // 1-Line Shadow-DOM Public NHI Hygiene Badge Widget
      const widgetMatch = pathname.match(/^\/widget\/([a-z0-9-]+)\.js$/i);
      if (method === 'GET' && (pathname === '/widget.js' || widgetMatch)) {
        const widgetPath = path.join(PUBLIC_DIR, 'widget.js');
        if (!fs.existsSync(widgetPath)) {
          return sendError(res, 404, 'WIDGET_NOT_FOUND', 'Widget bundle missing');
        }
        const js = fs.readFileSync(widgetPath, 'utf8');
        setSecurityHeaders(res, 'application/javascript; charset=utf-8', {
          allowEmbed: true,
          cacheControl: 'public, max-age=60',
        });
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.writeHead(200);
        return res.end(js);
      }

      // Public zero-leakage posture summary for Shadow-DOM widget
      const pubPostureMatch = pathname.match(/^\/api\/public\/posture\/([a-z0-9-]+)$/i);
      if (method === 'GET' && (pathname === '/api/public/posture' || pubPostureMatch)) {
        const posture = computeWorkspacePosture(store);
        setSecurityHeaders(res, 'application/json; charset=utf-8', { allowEmbed: true });
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.writeHead(200);
        return res.end(
          JSON.stringify({
            organizationName: store.state.workspace.organizationName,
            workspaceSlug: store.state.workspace.slug,
            postureScore: posture.postureScore,
            grade: posture.grade,
            activeIdentities: posture.totals.activeIdentities,
            orphanedCount: posture.totals.orphanedCount,
            overdueUnwaivedCount: posture.totals.overdueUnwaivedCount,
            frameworks: posture.frameworks.map((f) => ({ code: f.code, status: f.status })),
            evaluatedAt: posture.evaluatedAt,
          })
        );
      }

      // ---- Zero-Leakage PIN-Gated Partner Credential Rotation Portal API ----
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const slug = normalizeSlug(body.slug || '');
        const pin = String(body.pin || '');
        const portal = store.state.portals.find((p) => p.slug === slug && p.active);
        if (!portal || !verifyPin(pin, portal.pinHash)) {
          return sendError(res, 401, 'INVALID_PORTAL_CREDENTIALS', 'Invalid partner portal slug or PIN');
        }
        const issued = signPortalToken(
          {
            portalId: portal.id,
            slug: portal.slug,
            partnerOrg: portal.partnerOrg,
          },
          store.state.workspace.portalSigningSecret,
          43200
        );
        store.appendAudit('portal.authenticated', `partner:${portal.partnerOrg}`, {
          portalId: portal.id,
          slug: portal.slug,
          jti: issued.jti,
        });
        store.save();
        return sendJson(res, 200, {
          token: issued.token,
          jti: issued.jti,
          expiresAt: issued.expiresAt,
          partnerOrg: portal.partnerOrg,
          slug: portal.slug,
        });
      }

      if (pathname.startsWith('/api/portal/')) {
        const rawToken = extractBearerToken(req) || parsedUrl.searchParams.get('token');
        const verified = verifyPortalToken(
          rawToken,
          store.state.workspace.portalSigningSecret,
          store.state.revokedJtis
        );
        if (!verified.valid) {
          return sendError(res, 401, verified.code, verified.reason);
        }
        const portal = store.state.portals.find((p) => p.id === verified.claims.portalId && p.active);
        if (!portal) {
          return sendError(res, 401, 'PORTAL_DISABLED', 'Partner portal is no longer active');
        }

        if (method === 'GET' && pathname === '/api/portal/session') {
          const scopedIdentities = store.state.identities
            .filter((i) => portal.identityIds.includes(i.id))
            .map((i) => sanitizePortalIdentity(store, i));
          const scopedRotations = store.state.rotations
            .filter((r) => portal.identityIds.includes(r.identityId))
            .map((r) => ({
              id: r.id,
              identityId: r.identityId,
              identityName: r.identityName,
              stage: r.stage,
              graceWindowHours: r.graceWindowHours,
              graceEndsAt: r.graceEndsAt,
              newPrefixHint: r.newPrefixHint,
              newEntropyBits: r.newEntropyBits,
              initiatedAt: r.initiatedAt,
              completedAt: r.completedAt,
              certificateId: r.certificateId,
            }));
          return sendJson(res, 200, {
            partnerOrg: portal.partnerOrg,
            slug: portal.slug,
            organizationName: store.state.workspace.organizationName,
            identities: scopedIdentities,
            rotations: scopedRotations,
          });
        }

        const portalRotMatch = pathname.match(/^\/api\/portal\/identities\/([^/]+)\/rotate$/);
        if (method === 'POST' && portalRotMatch) {
          const targetId = portalRotMatch[1];
          if (!portal.identityIds.includes(targetId)) {
            return sendError(res, 403, 'PORTAL_SCOPE_DENIED', 'Identity is outside this partner portal scope');
          }
          const body = await readJsonBody(req);
          const result = initiateRotation(
            store,
            targetId,
            {
              newSecret: body.newSecret,
              newSecretFingerprint: body.newSecretFingerprint,
              newPrefixHint: body.newPrefixHint,
              graceWindowHours: body.graceWindowHours,
              reason: body.reason || 'partner_self_service_rotation',
              initiatedVia: `partner_portal:${portal.slug}`,
            },
            `partner:${portal.partnerOrg}`
          );
          emitLive('portal.rotation_submitted', {
            portalId: portal.id,
            partnerOrg: portal.partnerOrg,
            identityId: targetId,
            rotationId: result.rotation.id,
          });
          return sendJson(res, 201, {
            rotation: {
              id: result.rotation.id,
              identityId: result.rotation.identityId,
              stage: result.rotation.stage,
              graceEndsAt: result.rotation.graceEndsAt,
              newPrefixHint: result.rotation.newPrefixHint,
              newEntropyBits: result.rotation.newEntropyBits,
            },
            identity: sanitizePortalIdentity(store, store.state.identities.find((i) => i.id === targetId)),
          });
        }

        if (method === 'GET' && pathname === '/api/portal/report.html') {
          const html = exportGovernanceHtmlReport(store, {
            mode: 'partner',
            partnerOrg: portal.partnerOrg,
          });
          setSecurityHeaders(res, 'text/html; charset=utf-8');
          res.writeHead(200);
          return res.end(html);
        }

        return sendError(res, 404, 'NOT_FOUND', 'Portal endpoint not found');
      }

      // ---- Authenticated Core API ----
      const actor = resolveApiActor(req);
      if (!actor) {
        return sendError(res, 401, 'UNAUTHORIZED', 'Valid Bearer API key required');
      }

      // Live SSE Telemetry Stream
      if (method === 'GET' && pathname === '/api/stream') {
        return sseHub.subscribe(req, res);
      }

      // Workspace Overview & Posture
      if (method === 'GET' && pathname === '/api/overview') {
        const posture = computeWorkspacePosture(store);
        const auditChain = store.verifyAuditChain();
        return sendJson(res, 200, {
          workspace: {
            id: store.state.workspace.id,
            slug: store.state.workspace.slug,
            name: store.state.workspace.name,
            organizationName: store.state.workspace.organizationName,
            complianceFrameworks: store.state.workspace.complianceFrameworks,
            defaultProdAdminSlaDays: store.state.workspace.defaultProdAdminSlaDays,
            defaultProdStandardSlaDays: store.state.workspace.defaultProdStandardSlaDays,
            defaultNonProdSlaDays: store.state.workspace.defaultNonProdSlaDays,
            dormantThresholdDays: store.state.workspace.dormantThresholdDays,
            minEntropyBits: store.state.workspace.minEntropyBits,
            globalKillSwitchActive: store.state.workspace.globalKillSwitchActive,
            globalKillSwitchReason: store.state.workspace.globalKillSwitchReason,
          },
          posture,
          auditChain,
          actor: { name: actor.name, role: actor.role },
          lastSweepAt: store.state.sweepState.lastSweepAt,
        });
      }

      // Global Kill-Switch
      if (method === 'POST' && pathname === '/api/kill-switch') {
        requireRoles(actor, ['admin', 'security_lead']);
        const body = await readJsonBody(req);
        const resState = setGlobalKillSwitch(store, {
          active: Boolean(body.active),
          reason: body.reason,
          actor,
        });
        emitLive(resState.active ? 'workspace.kill_switch_engaged' : 'workspace.kill_switch_released', resState);
        return sendJson(res, 200, resState);
      }

      // ---- Owners & HR Offboarding ----
      if (method === 'GET' && pathname === '/api/owners') {
        const mask = isObserverLike(actor);
        const owners = store.state.owners.map((o) => ({
          ...o,
          email: mask ? `${o.email.slice(0, 2)}***@${o.email.split('@')[1] || 'hidden'}` : o.email,
          ownedIdentityCount: store.state.identities.filter((i) => i.ownerId === o.id && i.status !== 'revoked').length,
        }));
        return sendJson(res, 200, { owners });
      }

      if (method === 'POST' && pathname === '/api/owners') {
        requireRoles(actor, ['admin', 'security_lead', 'platform_lead']);
        const body = await readJsonBody(req);
        const owner = createOwner(store, body, actor);
        emitLive('owner.created', { ownerId: owner.id, name: owner.name, team: owner.team });
        return sendJson(res, 201, { owner });
      }

      const offboardMatch = pathname.match(/^\/api\/owners\/([^/]+)\/offboard$/);
      if (method === 'POST' && offboardMatch) {
        requireRoles(actor, ['admin', 'security_lead']);
        const body = await readJsonBody(req);
        const result = offboardOwner(store, offboardMatch[1], {
          reason: body.reason,
          autoQuarantine: Boolean(body.autoQuarantine),
          actor,
        });
        emitLive('owner.offboarded', {
          ownerId: result.owner.id,
          ownerName: result.owner.name,
          affectedCount: result.affectedIdentities.length,
          autoQuarantine: Boolean(body.autoQuarantine),
        });
        return sendJson(res, 200, result);
      }

      // ---- NHI Inventory ----
      if (method === 'GET' && pathname === '/api/identities') {
        const envFilter = parsedUrl.searchParams.get('environment');
        const statusFilter = parsedUrl.searchParams.get('status');
        const riskFilter = parsedUrl.searchParams.get('riskTier');
        const teamFilter = parsedUrl.searchParams.get('team');
        const mask = isObserverLike(actor);

        let list = store.state.identities
          .filter((nhi) => canAccessIdentity(actor, nhi))
          .map((nhi) => enrichIdentity(store, nhi, { maskInternal: mask }));

        if (envFilter) list = list.filter((i) => i.environment === envFilter.toLowerCase());
        if (statusFilter) list = list.filter((i) => i.status === statusFilter.toLowerCase());
        if (riskFilter) list = list.filter((i) => i.riskTier === riskFilter.toLowerCase());
        if (teamFilter) list = list.filter((i) => i.team === teamFilter.toLowerCase());

        return sendJson(res, 200, { identities: list, total: list.length });
      }

      if (method === 'POST' && pathname === '/api/identities') {
        requireRoles(actor, ['admin', 'security_lead', 'platform_lead', 'service_owner']);
        const body = await readJsonBody(req);
        if (
          actor.role === 'service_owner' &&
          Array.isArray(actor.allowedTeams) &&
          body.team &&
          !actor.allowedTeams.includes(String(body.team).toLowerCase())
        ) {
          return sendError(res, 403, 'TEAM_SCOPE_DENIED', 'Cannot create NHI outside allowed team scope');
        }
        const identity = createIdentity(store, body, actor);
        emitLive('nhi.created', {
          identityId: identity.id,
          name: identity.name,
          environment: identity.environment,
          riskTier: identity.riskTier,
        });
        return sendJson(res, 201, { identity });
      }

      const singleNhiMatch = pathname.match(/^\/api\/identities\/([^/]+)$/);
      if (method === 'GET' && singleNhiMatch) {
        const nhi = store.state.identities.find((i) => i.id === singleNhiMatch[1]);
        if (!nhi) return sendError(res, 404, 'NHI_NOT_FOUND', 'NHI not found');
        if (!canAccessIdentity(actor, nhi)) {
          return sendError(res, 403, 'SCOPE_DENIED', 'NHI is outside API key scope');
        }
        return sendJson(res, 200, {
          identity: enrichIdentity(store, nhi, { maskInternal: isObserverLike(actor) }),
        });
      }

      const blastMatch = pathname.match(/^\/api\/identities\/([^/]+)\/blast-radius$/);
      if (method === 'GET' && blastMatch) {
        const nhi = store.state.identities.find((i) => i.id === blastMatch[1]);
        if (!nhi) return sendError(res, 404, 'NHI_NOT_FOUND', 'NHI not found');
        if (!canAccessIdentity(actor, nhi)) {
          return sendError(res, 403, 'SCOPE_DENIED', 'NHI is outside API key scope');
        }
        return sendJson(res, 200, getBlastRadiusSummary(store, nhi.id));
      }

      const reassignMatch = pathname.match(/^\/api\/identities\/([^/]+)\/reassign$/);
      if (method === 'POST' && reassignMatch) {
        requireRoles(actor, ['admin', 'security_lead', 'platform_lead']);
        const body = await readJsonBody(req);
        const identity = reassignIdentityOwner(store, reassignMatch[1], body.ownerId, actor);
        emitLive('nhi.owner_reassigned', { identityId: identity.id, ownerId: identity.ownerId });
        return sendJson(res, 200, { identity });
      }

      const revokeMatch = pathname.match(/^\/api\/identities\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokeMatch) {
        requireRoles(actor, ['admin', 'security_lead', 'platform_lead']);
        const body = await readJsonBody(req);
        const result = revokeIdentityKillSwitch(store, revokeMatch[1], {
          reason: body.reason,
          incidentRef: body.incidentRef,
          actor,
        });
        emitLive('nhi.kill_switch_revoked', {
          identityId: result.identity.id,
          name: result.identity.name,
          reason: result.identity.revocationReason,
          certId: result.certificate.certId,
        });
        return sendJson(res, 200, result);
      }

      // ---- Dual-Stage Grace-Window Rotations ----
      if (method === 'GET' && pathname === '/api/rotations') {
        const list = store.state.rotations.filter((r) => {
          const nhi = store.state.identities.find((i) => i.id === r.identityId);
          return !nhi || canAccessIdentity(actor, nhi);
        });
        return sendJson(res, 200, { rotations: list });
      }

      const initRotMatch = pathname.match(/^\/api\/identities\/([^/]+)\/rotate$/);
      if (method === 'POST' && initRotMatch) {
        requireRoles(actor, ['admin', 'security_lead', 'platform_lead', 'service_owner']);
        const nhi = store.state.identities.find((i) => i.id === initRotMatch[1]);
        if (!nhi) return sendError(res, 404, 'NHI_NOT_FOUND', 'NHI not found');
        if (!canAccessIdentity(actor, nhi)) {
          return sendError(res, 403, 'SCOPE_DENIED', 'NHI is outside API key scope');
        }
        const body = await readJsonBody(req);
        const result = initiateRotation(store, nhi.id, body, actor);
        emitLive('rotation.initiated', {
          rotationId: result.rotation.id,
          identityId: nhi.id,
          graceEndsAt: result.rotation.graceEndsAt,
        });
        return sendJson(res, 201, result);
      }

      const verifyCutoverMatch = pathname.match(/^\/api\/rotations\/([^/]+)\/verify-cutover$/);
      if (method === 'POST' && verifyCutoverMatch) {
        requireRoles(actor, ['admin', 'security_lead', 'platform_lead', 'service_owner']);
        const body = await readJsonBody(req);
        const rotation = verifyRotationCutover(store, verifyCutoverMatch[1], {
          services: body.services,
          zeroOldTrafficConfirmed: body.zeroOldTrafficConfirmed !== false,
          actor,
        });
        emitLive('rotation.cutover_verified', { rotationId: rotation.id, stage: rotation.stage });
        return sendJson(res, 200, { rotation });
      }

      const completeRotMatch = pathname.match(/^\/api\/rotations\/([^/]+)\/complete$/);
      if (method === 'POST' && completeRotMatch) {
        requireRoles(actor, ['admin', 'security_lead', 'platform_lead', 'service_owner']);
        const body = await readJsonBody(req);
        const result = completeRotation(store, completeRotMatch[1], {
          forceCutover: Boolean(body.forceCutover),
          actor,
        });
        emitLive('rotation.completed', {
          rotationId: result.rotation.id,
          identityId: result.identity.id,
          certId: result.certificate.certId,
        });
        return sendJson(res, 200, result);
      }

      const abortRotMatch = pathname.match(/^\/api\/rotations\/([^/]+)\/abort$/);
      if (method === 'POST' && abortRotMatch) {
        requireRoles(actor, ['admin', 'security_lead', 'platform_lead']);
        const body = await readJsonBody(req);
        const result = abortRotation(store, abortRotMatch[1], { reason: body.reason, actor });
        emitLive('rotation.aborted', { rotationId: result.rotation.id, reason: result.rotation.abortReason });
        return sendJson(res, 200, result);
      }

      // ---- Dual-Control SoD Exception Waivers ----
      if (method === 'GET' && pathname === '/api/waivers') {
        return sendJson(res, 200, { waivers: store.state.waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        requireRoles(actor, ['admin', 'security_lead', 'platform_lead', 'service_owner']);
        const body = await readJsonBody(req);
        const waiver = requestWaiver(store, body, actor);
        emitLive('waiver.requested', { waiverId: waiver.id, identityId: waiver.identityId });
        return sendJson(res, 201, { waiver });
      }

      const approveWaiverMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && approveWaiverMatch) {
        requireRoles(actor, ['admin', 'security_lead']);
        const body = await readJsonBody(req);
        const approverActor = body.approverEmail ? { email: body.approverEmail } : actor;
        const result = approveWaiver(store, approveWaiverMatch[1], {
          notes: body.notes,
          actor: approverActor,
        });
        emitLive('waiver.approved', {
          waiverId: result.waiver.id,
          identityId: result.waiver.identityId,
          certId: result.certificate.certId,
        });
        return sendJson(res, 200, result);
      }

      const rejectWaiverMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/reject$/);
      if (method === 'POST' && rejectWaiverMatch) {
        requireRoles(actor, ['admin', 'security_lead']);
        const body = await readJsonBody(req);
        const waiver = rejectWaiver(store, rejectWaiverMatch[1], { notes: body.notes, actor });
        emitLive('waiver.rejected', { waiverId: waiver.id, identityId: waiver.identityId });
        return sendJson(res, 200, { waiver });
      }

      // ---- Zero-Knowledge Secret & Entropy Scanner ----
      if (method === 'POST' && pathname === '/api/scanner/entropy') {
        const body = await readJsonBody(req);
        if (!body.secret) {
          return sendError(res, 400, 'MISSING_SECRET', 'secret string is required for zero-knowledge entropy check');
        }
        const evaluation = evaluateCandidateSecret(store, body.secret, { minEntropyBits: body.minEntropyBits });
        return sendJson(res, 200, { evaluation });
      }

      if (method === 'POST' && pathname === '/api/scanner/scan') {
        requireRoles(actor, ['admin', 'security_lead', 'platform_lead', 'service_owner']);
        const body = await readJsonBody(req);
        const result = scanTextForLeaks(store, {
          content: body.content,
          source: body.source || 'inline_scan',
          createFindings: Boolean(body.createFindings),
          actor,
        });
        if (result.scan.detectionCount > 0) {
          emitLive('leak.detected', {
            scanId: result.scan.id,
            source: result.scan.source,
            detectionCount: result.scan.detectionCount,
            criticalCount: result.scan.criticalCount,
          });
        }
        return sendJson(res, 200, result);
      }

      if (method === 'GET' && pathname === '/api/scanner/history') {
        return sendJson(res, 200, { scans: store.state.scanHistory });
      }

      // ---- Lifecycle Radar & Findings ----
      if (method === 'POST' && pathname === '/api/radar/tick') {
        requireRoles(actor, ['admin', 'security_lead', 'platform_lead']);
        const body = await readJsonBody(req);
        const sweep = runRadarSweep(store, {
          cooldownHours: body.cooldownHours !== undefined ? Number(body.cooldownHours) : 24,
          actor,
        });
        if (sweep.alertsEmitted > 0) {
          emitLive('radar.alerts_emitted', {
            alertsEmitted: sweep.alertsEmitted,
            findingsCreated: sweep.findingsCreated,
            alerts: sweep.alerts,
          });
        }
        return sendJson(res, 200, sweep);
      }

      if (method === 'GET' && pathname === '/api/findings') {
        const mask = isObserverLike(actor);
        const findings = store.state.findings.map((f) => {
          if (!mask) return f;
          const { internalNotes, ...rest } = f;
          return rest;
        });
        return sendJson(res, 200, { findings });
      }

      const resolveFindingMatch = pathname.match(/^\/api\/findings\/([^/]+)\/resolve$/);
      if (method === 'POST' && resolveFindingMatch) {
        requireRoles(actor, ['admin', 'security_lead', 'platform_lead']);
        const body = await readJsonBody(req);
        const finding = resolveFinding(store, resolveFindingMatch[1], {
          resolutionNotes: body.resolutionNotes,
          actor,
        });
        return sendJson(res, 200, { finding });
      }

      // ---- CI/CD NHI Hygiene Gate ----
      if (method === 'POST' && pathname === '/api/gates/evaluate') {
        const body = await readJsonBody(req);
        const evaluation = evaluateNhiGate(store, body, actor);
        if (evaluation.decision === 'BLOCK') {
          emitLive('gate.blocked', {
            evaluationId: evaluation.id,
            scope: evaluation.scope,
            blockerCount: evaluation.blockerCount,
          });
        }
        return sendJson(res, 200, { evaluation });
      }

      if (method === 'GET' && pathname === '/api/gates/history') {
        return sendJson(res, 200, { evaluations: store.state.gateEvaluations });
      }

      // ---- Certificates & Signing Key Rotation ----
      if (method === 'GET' && pathname === '/api/certificates') {
        return sendJson(res, 200, {
          activeKid: store.state.signingKeys.activeKid,
          certificates: store.state.certificates,
        });
      }

      if (method === 'POST' && pathname === '/api/certificates/posture') {
        requireRoles(actor, ['admin', 'security_lead']);
        const result = issuePostureCertificate(store, actor);
        emitLive('certificate.posture_issued', {
          certId: result.certificate.certId,
          postureScore: result.posture.postureScore,
        });
        return sendJson(res, 201, result);
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const verification = verifyCertificateWithJwks(body.certificate, store.getJwks());
        return sendJson(res, 200, { verification });
      }

      if (method === 'POST' && pathname === '/api/signing-keys/rotate') {
        requireRoles(actor, ['admin', 'security_lead']);
        const rotated = store.rotateSigningKey(actor);
        return sendJson(res, 200, rotated);
      }

      // ---- AES-256-GCM AAD Evidence Vault ----
      if (method === 'GET' && pathname === '/api/vault/documents') {
        return sendJson(res, 200, {
          activeKeyId: store.state.vaultKeys.activeKeyId,
          documents: store.state.vaultDocuments.map(summarizeVaultDocument),
        });
      }

      if (method === 'POST' && pathname === '/api/vault/documents') {
        requireRoles(actor, ['admin', 'security_lead', 'platform_lead']);
        const body = await readJsonBody(req);
        const doc = storeVaultDocument(store, body, actor);
        return sendJson(res, 201, { document: doc });
      }

      const decryptDocMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/decrypt$/);
      if (method === 'POST' && decryptDocMatch) {
        requireRoles(actor, ['admin', 'security_lead', 'auditor']);
        const body = await readJsonBody(req);
        const result = decryptVaultDocument(store, decryptDocMatch[1], {
          version: body.version,
          actor,
        });
        return sendJson(res, 200, { document: result });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-key') {
        requireRoles(actor, ['admin', 'security_lead']);
        const result = rotateVaultKek(store, actor);
        return sendJson(res, 200, result);
      }

      // ---- Partner Portal Administration ----
      if (method === 'GET' && pathname === '/api/portals') {
        requireRoles(actor, ['admin', 'security_lead', 'platform_lead', 'auditor']);
        const portals = store.state.portals.map((p) => ({
          id: p.id,
          slug: p.slug,
          partnerOrg: p.partnerOrg,
          contactEmail: p.contactEmail,
          identityIds: p.identityIds,
          active: p.active,
          createdBy: p.createdBy,
          createdAt: p.createdAt,
        }));
        return sendJson(res, 200, { portals });
      }

      if (method === 'POST' && pathname === '/api/portals') {
        requireRoles(actor, ['admin', 'security_lead']);
        const body = await readJsonBody(req);
        const slug = normalizeSlug(body.slug || body.partnerOrg || '');
        if (!isValidSlug(slug)) {
          return sendError(res, 400, 'INVALID_PORTAL_SLUG', 'Valid lowercase portal slug required');
        }
        if (store.state.portals.some((p) => p.slug === slug)) {
          return sendError(res, 409, 'PORTAL_SLUG_EXISTS', `Portal slug "${slug}" already exists`);
        }
        const pin = String(body.pin || '').trim();
        if (pin.length < 6) {
          return sendError(res, 400, 'WEAK_PORTAL_PIN', 'Portal access PIN must be at least 6 characters');
        }
        const identityIds = Array.isArray(body.identityIds) ? body.identityIds.map(String) : [];
        const portal = {
          id: randomId('prt_', 8),
          slug,
          partnerOrg: String(body.partnerOrg || slug).trim(),
          contactEmail: String(body.contactEmail || '').trim().toLowerCase(),
          identityIds,
          pinHash: hashPin(pin),
          active: true,
          createdBy: normalizeActor(actor),
          createdAt: new Date().toISOString(),
        };
        store.state.portals.push(portal);
        store.appendAudit('portal.created', actor, {
          portalId: portal.id,
          slug: portal.slug,
          partnerOrg: portal.partnerOrg,
          identityCount: identityIds.length,
        });
        store.save();
        return sendJson(res, 201, {
          portal: {
            id: portal.id,
            slug: portal.slug,
            partnerOrg: portal.partnerOrg,
            contactEmail: portal.contactEmail,
            identityIds: portal.identityIds,
            active: portal.active,
            createdAt: portal.createdAt,
          },
        });
      }

      if (method === 'POST' && pathname === '/api/portals/revoke-token') {
        requireRoles(actor, ['admin', 'security_lead']);
        const body = await readJsonBody(req);
        if (!body.jti) return sendError(res, 400, 'MISSING_JTI', 'jti is required');
        store.revokeJti(String(body.jti), actor, body.reason || 'admin_revocation');
        return sendJson(res, 200, { revoked: true, jti: String(body.jti) });
      }

      // ---- Webhooks ----
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireRoles(actor, ['admin', 'security_lead', 'platform_lead', 'auditor']);
        const webhooks = store.state.webhooks.map((w) => ({
          id: w.id,
          name: w.name,
          url: w.url,
          format: w.format,
          events: w.events,
          active: w.active,
          hasPreviousSecret: Boolean(w.previousSecret),
          previousSecretExpiresAt: w.previousSecretExpiresAt,
          createdBy: w.createdBy,
          createdAt: w.createdAt,
        }));
        return sendJson(res, 200, {
          webhooks,
          deliveries: store.state.webhookDeliveries.slice(0, 50),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requireRoles(actor, ['admin', 'security_lead']);
        const body = await readJsonBody(req);
        const webhook = registerWebhook(store, body, actor, { allowLocalhost: allowLocalhostWebhooks });
        return sendJson(res, 201, { webhook });
      }

      const rotateWhMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && rotateWhMatch) {
        requireRoles(actor, ['admin', 'security_lead']);
        const body = await readJsonBody(req);
        const webhook = rotateWebhookSecret(store, rotateWhMatch[1], {
          graceHours: body.graceHours,
          actor,
        });
        return sendJson(res, 200, { webhook });
      }

      const testWhMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/test$/);
      if (method === 'POST' && testWhMatch) {
        requireRoles(actor, ['admin', 'security_lead']);
        const wh = store.state.webhooks.find((w) => w.id === testWhMatch[1]);
        if (!wh) return sendError(res, 404, 'WEBHOOK_NOT_FOUND', 'Webhook not found');
        const delivery = await deliverToWebhook(
          store,
          wh,
          'keyforge.test_ping',
          { message: 'KeyForge signed webhook connectivity check', triggeredBy: normalizeActor(actor) },
          { allowLocalhost: allowLocalhostWebhooks }
        );
        return sendJson(res, 200, { delivery });
      }

      const replayWhMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && replayWhMatch) {
        requireRoles(actor, ['admin', 'security_lead']);
        const delivery = await replayDelivery(store, replayWhMatch[1], {
          allowLocalhost: allowLocalhostWebhooks,
        });
        return sendJson(res, 200, { delivery });
      }

      // ---- RBAC API Keys ----
      if (method === 'GET' && pathname === '/api/api-keys') {
        requireRoles(actor, ['admin', 'security_lead']);
        const keys = store.state.apiKeys.map((k) => ({
          id: k.id,
          name: k.name,
          role: k.role,
          prefix: k.prefix,
          allowedEnvironments: k.allowedEnvironments,
          allowedTeams: k.allowedTeams,
          active: k.active,
          createdBy: k.createdBy,
          createdAt: k.createdAt,
          revokedAt: k.revokedAt,
        }));
        return sendJson(res, 200, { apiKeys: keys });
      }

      if (method === 'POST' && pathname === '/api/api-keys') {
        requireRoles(actor, ['admin']);
        const body = await readJsonBody(req);
        const created = store.createApiKey({
          name: body.name,
          role: body.role || 'observer',
          allowedEnvironments: body.allowedEnvironments,
          allowedTeams: body.allowedTeams,
          createdBy: actor,
        });
        return sendJson(res, 201, { apiKey: created });
      }

      const revokeKeyMatch = pathname.match(/^\/api\/api-keys\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokeKeyMatch) {
        requireRoles(actor, ['admin']);
        const rec = store.revokeApiKey(revokeKeyMatch[1], actor);
        if (!rec) return sendError(res, 404, 'API_KEY_NOT_FOUND', 'API key not found');
        return sendJson(res, 200, { revoked: true, keyId: rec.id });
      }

      // ---- Exports & Tamper-Evident Audit Chain ----
      if (method === 'GET' && pathname === '/api/exports/identities.csv') {
        const buf = exportIdentitiesCsvBuffer(store, { maskInternal: isObserverLike(actor) });
        setSecurityHeaders(res, 'text/csv; charset=utf-8');
        res.setHeader('Content-Disposition', 'attachment; filename="keyforge-identities.csv"');
        res.writeHead(200);
        return res.end(buf);
      }

      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        requireRoles(actor, ['admin', 'security_lead', 'auditor']);
        const buf = exportAuditCsvBuffer(store);
        setSecurityHeaders(res, 'text/csv; charset=utf-8');
        res.setHeader('Content-Disposition', 'attachment; filename="keyforge-audit.csv"');
        res.writeHead(200);
        return res.end(buf);
      }

      if (method === 'GET' && pathname === '/api/exports/report.html') {
        const mode = parsedUrl.searchParams.get('mode') === 'partner' ? 'partner' : 'executive';
        const html = exportGovernanceHtmlReport(store, {
          mode: isObserverLike(actor) ? 'partner' : mode,
        });
        setSecurityHeaders(res, 'text/html; charset=utf-8');
        res.writeHead(200);
        return res.end(html);
      }

      if (method === 'GET' && pathname === '/api/exports/forensic-bundle.json') {
        requireRoles(actor, ['admin', 'security_lead', 'auditor']);
        return sendJson(res, 200, buildForensicBundle(store));
      }

      if (method === 'GET' && pathname === '/api/audit') {
        const verification = store.verifyAuditChain();
        return sendJson(res, 200, {
          verification,
          entries: store.state.auditLog.slice(-100).reverse(),
        });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        return sendJson(res, 200, { verification: store.verifyAuditChain() });
      }

      return sendError(res, 404, 'NOT_FOUND', `Route not found: ${method} ${pathname}`);
    } catch (err) {
      const status = Number(err.statusCode) || 500;
      const extra = {};
      if (err.evaluation) extra.evaluation = err.evaluation;
      if (err.unverifiedServices) extra.unverifiedServices = err.unverifiedServices;
      if (err.details) extra.details = err.details;
      return sendError(res, status, err.code || 'INTERNAL_ERROR', err.message || 'Server error', extra);
    }
  });

  server.on('close', () => {
    sseHub.closeAll();
  });

  return { server, store, sseHub, seedInfo };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4052);
  const host = process.env.HOST || '127.0.0.1';
  const dataFile = process.env.KEYFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'keyforge-state.json');
  const { server, seedInfo } = createKeyForgeServer({
    dataFile,
    allowUnauthenticatedStudio: process.env.KEYFORGE_STUDIO_OPEN === 'true',
  });
  server.listen(port, host, () => {
    console.log(`KeyForge listening on http://${host}:${port}`);
    if (seedInfo.adminToken) {
      console.log(`Seeded Admin Token Prefix: ${seedInfo.adminToken.slice(0, 14)}...`);
    }
  });
}

module.exports = { createKeyForgeServer };
