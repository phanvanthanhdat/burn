'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const { AtomicJsonStore } = require('./store');
const { SseHub } = require('./sse-hub');
const {
  randomId,
  sha256Hex,
  sanitizeObject,
  hashPin,
  verifyPin,
  generateApiKey,
  signToken,
  verifyToken,
  generateEd25519Keypair,
  verifyEd25519Certificate,
  generateVaultKey,
  encryptVaultBlob,
  decryptVaultBlob,
  assertSafeWebhookUrl,
  appendAudit,
  verifyAuditChain
} = require('./security');
const { evaluateFreezeStatus, createFreezeWindow, grantBreakGlassOverride } = require('./freeze-engine');
const {
  computeReleaseRisk,
  buildDefaultChecklist,
  computeCabQuorum,
  recordCabDecision,
  evaluateReleaseGate
} = require('./gate-engine');
const { computeDoraMetrics, runGovernanceSweep } = require('./dora-engine');
const { deliverSingleWebhook, dispatchWebhookEvent } = require('./webhook-engine');
const {
  exportReleasesCsv,
  exportDoraCsv,
  exportAuditCsv,
  renderSoc2EvidenceHtml,
  renderPrometheusMetrics,
  buildForensicBundle
} = require('./exporters');
const { createInitialState } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 2 * 1024 * 1024;
const STARTED_AT_MS = Date.now();

const STATIC_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function sendText(res, statusCode, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(text);
}

function sendBuffer(res, statusCode, buffer, contentType, extraHeaders = {}) {
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    'Content-Length': buffer.length,
    ...extraHeaders
  });
  res.end(buffer);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Request payload too large'), { statusCode: 413, code: 'PAYLOAD_TOO_LARGE' }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(sanitizeObject(JSON.parse(raw)));
      } catch {
        reject(Object.assign(new Error('Invalid JSON body'), { statusCode: 400, code: 'INVALID_JSON' }));
      }
    });
    req.on('error', (err) => reject(err));
  });
}

function getJwksPublic(state) {
  return {
    keys: (state.signingKeys || []).map((k) => ({
      kid: k.kid,
      alg: k.alg || 'EdDSA',
      kty: k.kty || 'OKP',
      crv: k.crv || 'Ed25519',
      x: k.x,
      use: k.use || 'sig',
      createdAt: k.createdAt
    }))
  };
}

function maskEmail(email) {
  const s = String(email || '');
  const idx = s.indexOf('@');
  if (idx <= 1) return '***';
  return `${s[0]}***${s.slice(idx)}`;
}

function serializeRelease(release, role = 'admin') {
  const safeEvidence = (release.evidenceItems || []).map((ev) => ({
    id: ev.id,
    label: ev.label,
    kind: ev.kind,
    sha256: ev.sha256,
    kid: ev.envelope ? ev.envelope.kid : null,
    uploadedBy: role === 'observer' ? maskEmail(ev.uploadedBy) : ev.uploadedBy,
    uploadedAt: ev.uploadedAt
  }));

  if (role === 'observer') {
    const { internalWhisperNotes, ...rest } = release;
    return {
      ...rest,
      authorEmail: maskEmail(release.authorEmail),
      createdBy: maskEmail(release.createdBy),
      cabApprovals: (release.cabApprovals || []).map((v) => ({
        ...v,
        approverEmail: maskEmail(v.approverEmail)
      })),
      evidenceItems: safeEvidence
    };
  }
  return {
    ...release,
    evidenceItems: safeEvidence
  };
}

function serializePublicRelease(release, svcMap) {
  const svc = svcMap.get(release.serviceId);
  return {
    id: release.id,
    serviceId: release.serviceId,
    serviceName: svc ? svc.name : release.serviceId,
    serviceSlug: svc ? svc.slug : release.serviceId,
    version: release.version,
    title: release.title,
    environment: release.environment,
    publicReleaseNotes: release.publicReleaseNotes || '',
    deployedAt: release.deployedAt,
    certified: Boolean(release.certificate && release.certificate.certificate),
    certificateFingerprint: release.certificate ? release.certificate.fingerprint : null
  };
}

function serializeCabPortalRelease(release, svcMap) {
  const svc = svcMap.get(release.serviceId);
  const { internalWhisperNotes, evidenceItems, ...rest } = release;
  return {
    id: rest.id,
    serviceId: rest.serviceId,
    serviceName: svc ? svc.name : rest.serviceId,
    version: rest.version,
    title: rest.title,
    environment: rest.environment,
    changeType: rest.changeType,
    blastRadius: rest.blastRadius,
    linesChanged: rest.linesChanged,
    breakingChange: rest.breakingChange,
    commitSha: rest.commitSha,
    authorEmail: rest.authorEmail,
    revision: rest.revision,
    status: rest.status,
    rollbackPlan: rest.rollbackPlan,
    risk: rest.risk,
    checklist: rest.checklist,
    cabApprovals: rest.cabApprovals,
    certificateFingerprint: rest.certificate ? rest.certificate.fingerprint : null,
    evidenceCount: (evidenceItems || []).length,
    createdAt: rest.createdAt
  };
}

function extractApiKey(req, urlObj) {
  const headerKey = req.headers['x-api-key'];
  if (headerKey) return String(headerKey).trim();
  const auth = req.headers.authorization || '';
  if (auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  const qKey = urlObj.searchParams.get('apiKey');
  if (qKey) return String(qKey).trim();
  return '';
}

function authenticate(state, req, urlObj) {
  const raw = extractApiKey(req, urlObj);
  if (!raw) return null;
  const hashed = sha256Hex(raw);
  const matched = (state.apiKeys || []).find((k) => k.enabled && k.hash === hashed);
  if (!matched) return null;
  return matched;
}

function assertRole(authKey, allowedRoles) {
  if (!authKey) {
    const err = new Error('Authentication required');
    err.statusCode = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  if (!allowedRoles.includes(authKey.role)) {
    const err = new Error(`Role "${authKey.role}" is not permitted for this action`);
    err.statusCode = 403;
    err.code = 'FORBIDDEN';
    throw err;
  }
}

function assertServiceScope(authKey, serviceId) {
  if (!serviceId) return;
  const scopes = authKey.scopedServiceIds || ['*'];
  if (scopes.includes('*')) return;
  if (!scopes.includes(serviceId)) {
    const err = new Error(`API key is not scoped for service "${serviceId}"`);
    err.statusCode = 403;
    err.code = 'SERVICE_SCOPE_FORBIDDEN';
    throw err;
  }
}

function serveStaticFile(res, relPath) {
  const normalized = path.normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, '');
  const fullPath = path.join(PUBLIC_DIR, normalized);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath) || !fs.statSync(fullPath).isFile()) {
    sendJson(res, 404, { error: 'Not Found' });
    return;
  }
  const ext = path.extname(fullPath).toLowerCase();
  const contentType = STATIC_TYPES[ext] || 'application/octet-stream';
  const buf = fs.readFileSync(fullPath);
  sendBuffer(res, 200, buf, contentType);
}

function createReleaseForgeServer(options = {}) {
  const dataPath = options.dataPath === undefined
    ? path.join(__dirname, '..', 'data', 'releaseforge-state.json')
    : options.dataPath;

  const store = new AtomicJsonStore(dataPath, () => createInitialState(options));
  const state = store.load();
  const sseHub = new SseHub();

  const persist = () => store.save();

  async function emitEvent(eventName, data) {
    sseHub.broadcast(eventName, data);
    await dispatchWebhookEvent(state, eventName, data, {
      allowLoopback: Boolean(options.allowLoopbackWebhooks ?? state.workspace?.allowLoopbackWebhooks)
    });
    persist();
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();

    // CORS headers for widget/portal embeds
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key, X-Portal-Token');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
    if (method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    try {
      // Static assets & UI pages
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStaticFile(res, 'portal.html');
      }
      if (method === 'GET' && ['/styles.css', '/app.js', '/portal.js', '/widget.js'].includes(pathname)) {
        return serveStaticFile(res, pathname.slice(1));
      }
      const widgetSlugMatch = pathname.match(/^\/widget\/([a-zA-Z0-9_-]+)\.js$/);
      if (method === 'GET' && widgetSlugMatch) {
        const widgetPath = path.join(PUBLIC_DIR, 'widget.js');
        const rawJs = fs.readFileSync(widgetPath, 'utf8');
        const injected = `window.__RELEASEFORGE_DEFAULT_SLUG__=${JSON.stringify(widgetSlugMatch[1])};\n${rawJs}`;
        return sendText(res, 200, injected, 'application/javascript; charset=utf-8');
      }

      // Public health, JWKS, Prometheus
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          product: 'ReleaseForge',
          version: '1.0.0',
          uptimeSec: Math.floor((Date.now() - STARTED_AT_MS) / 1000),
          activeSigningKid: state.signingKeys?.[0]?.kid || null,
          activeVaultKid: state.vaultKeys?.[0]?.kid || null,
          releasesCount: (state.releases || []).length,
          servicesCount: (state.services || []).length
        });
      }

      if (method === 'GET' && pathname === '/.well-known/releaseforge-keys.json') {
        return sendJson(res, 200, getJwksPublic(state));
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, renderPrometheusMetrics(state), 'text/plain; version=0.0.4; charset=utf-8');
      }

      // Zero-leakage Portal PIN unlock
      if (method === 'POST' && pathname === '/api/portal/unlock') {
        const body = await readJsonBody(req);
        if (!state.workspace.portalPinEnabled) {
          const signed = signToken({ scope: 'portal_changelog' }, state.workspace.tokenSecret, 3600 * 12, 'RFRP1');
          return sendJson(res, 200, { unlocked: true, portalToken: signed.token, jti: signed.payload.jti });
        }
        if (!verifyPin(body.pin, state.workspace.portalPinHash)) {
          return sendJson(res, 401, { code: 'INVALID_PIN', error: 'Invalid portal PIN' });
        }
        const signed = signToken({ scope: 'portal_changelog' }, state.workspace.tokenSecret, 3600 * 12, 'RFRP1');
        return sendJson(res, 200, { unlocked: true, portalToken: signed.token, jti: signed.payload.jti });
      }

      // Zero-leakage Public Customer Release Notes & Freeze Status
      if (method === 'GET' && pathname === '/api/public/changelog') {
        if (state.workspace.portalPinEnabled) {
          const portalTok = String(req.headers['x-portal-token'] || urlObj.searchParams.get('portalToken') || '').trim();
          const verified = verifyToken(portalTok, state.workspace.tokenSecret, state.revokedJtis, 'RFRP1');
          if (!verified.valid) {
            return sendJson(res, 401, {
              code: verified.code === 'TOKEN_REVOKED' ? 'TOKEN_REVOKED' : 'PIN_REQUIRED',
              pinRequired: true,
              error: verified.error
            });
          }
        }
        const slugFilter = urlObj.searchParams.get('slug') || urlObj.searchParams.get('service') || '';
        const svcMap = new Map((state.services || []).map((s) => [s.id, s]));
        const freezeStatus = evaluateFreezeStatus(state, { environment: 'production' });

        let published = (state.releases || []).filter(
          (r) => r.status === 'deployed' && r.customerNotesPublished && r.publicReleaseNotes
        );
        if (slugFilter && slugFilter !== state.workspace.slug) {
          published = published.filter((r) => {
            const svc = svcMap.get(r.serviceId);
            return r.serviceId === slugFilter || (svc && svc.slug === slugFilter);
          });
        }
        published.sort((a, b) => Date.parse(b.deployedAt || b.createdAt) - Date.parse(a.deployedAt || a.createdAt));

        return sendJson(res, 200, {
          workspace: {
            name: state.workspace.name,
            slug: state.workspace.slug,
            pinProtected: Boolean(state.workspace.portalPinEnabled)
          },
          productionFreeze: {
            frozen: freezeStatus.frozen,
            activeCount: freezeStatus.hardFreezes.length
          },
          services: (state.services || []).map((s) => ({
            id: s.id,
            name: s.name,
            slug: s.slug,
            currentProdVersion: s.currentProdVersion
          })),
          releases: published.map((r) => serializePublicRelease(r, svcMap))
        });
      }

      // Zero-leakage 1-Click CAB Approver Sign-Off Portal (RFCA1 token)
      if (method === 'GET' && pathname === '/api/portal/cab') {
        const cabTok = String(urlObj.searchParams.get('token') || req.headers['x-portal-token'] || '').trim();
        const verified = verifyToken(cabTok, state.workspace.tokenSecret, state.revokedJtis, 'RFCA1');
        if (!verified.valid) {
          return sendJson(res, 401, { code: verified.code, error: verified.error });
        }
        const release = (state.releases || []).find((r) => r.id === verified.payload.releaseId);
        if (!release) {
          return sendJson(res, 404, { code: 'RELEASE_NOT_FOUND', error: 'Release not found' });
        }
        const svcMap = new Map((state.services || []).map((s) => [s.id, s]));
        const risk = computeReleaseRisk(release, svcMap.get(release.serviceId), state.releases || []);
        release.risk = risk;
        const cabStatus = computeCabQuorum(release, risk);
        return sendJson(res, 200, {
          approver: {
            name: verified.payload.approverName,
            email: verified.payload.approverEmail,
            role: verified.payload.approverRole
          },
          cabStatus,
          release: serializeCabPortalRelease(release, svcMap)
        });
      }

      if (method === 'POST' && pathname === '/api/portal/cab/decide') {
        const body = await readJsonBody(req);
        const cabTok = String(body.token || urlObj.searchParams.get('token') || req.headers['x-portal-token'] || '').trim();
        const verified = verifyToken(cabTok, state.workspace.tokenSecret, state.revokedJtis, 'RFCA1');
        if (!verified.valid) {
          return sendJson(res, 401, { code: verified.code, error: verified.error });
        }
        const release = (state.releases || []).find((r) => r.id === verified.payload.releaseId);
        if (!release) {
          return sendJson(res, 404, { code: 'RELEASE_NOT_FOUND', error: 'Release not found' });
        }
        const result = recordCabDecision(state, release, {
          approver: verified.payload.approverName || verified.payload.approverEmail,
          approverEmail: verified.payload.approverEmail,
          approverRole: verified.payload.approverRole || 'engineering',
          decision: body.decision,
          comment: body.comment || ''
        });
        appendAudit(state, `cab.${body.decision}`, verified.payload.approverEmail, 'release', release.id, {
          via: 'portal_magic_link',
          role: verified.payload.approverRole,
          quorumMet: result.cabStatus.quorumMet,
          certificateFingerprint: result.certificate ? result.certificate.fingerprint : null
        });
        persist();
        await emitEvent(body.decision === 'approved' ? 'cab.approved' : 'cab.rejected', {
          releaseId: release.id,
          version: release.version,
          approverEmail: verified.payload.approverEmail,
          quorumMet: result.cabStatus.quorumMet
        });
        return sendJson(res, 200, {
          vote: result.vote,
          cabStatus: result.cabStatus,
          releaseStatus: release.status,
          certificate: result.certificate
        });
      }

      // --- Authenticated API routes ---
      const authKey = authenticate(state, req, urlObj);
      if (!authKey) {
        return sendJson(res, 401, { code: 'UNAUTHORIZED', error: 'Valid API key required (X-API-Key or Bearer)' });
      }
      const actor = `${authKey.role}:${authKey.name}`;

      // SSE Stream
      if (method === 'GET' && pathname === '/api/stream') {
        sseHub.subscribe(res, { role: authKey.role, keyId: authKey.id });
        return;
      }

      // Workspace overview
      if (method === 'GET' && pathname === '/api/workspace') {
        const dora = computeDoraMetrics(state, { days: 30, environment: 'production' });
        const freezeStatus = evaluateFreezeStatus(state, { environment: 'production' });
        const auditCheck = verifyAuditChain(state.auditLog || []);
        return sendJson(res, 200, {
          workspace: {
            name: state.workspace.name,
            slug: state.workspace.slug,
            portalPinEnabled: Boolean(state.workspace.portalPinEnabled),
            cabSlaHours: state.workspace.cabSlaHours || 24,
            createdAt: state.workspace.createdAt
          },
          auth: {
            keyId: authKey.id,
            name: authKey.name,
            role: authKey.role,
            scopedServiceIds: authKey.scopedServiceIds || ['*']
          },
          crypto: {
            activeSigningKid: state.signingKeys?.[0]?.kid || null,
            signingKeysCount: (state.signingKeys || []).length,
            activeVaultKid: state.vaultKeys?.[0]?.kid || null,
            vaultKeysCount: (state.vaultKeys || []).length
          },
          dora,
          freezeStatus,
          auditCheck,
          counts: {
            services: (state.services || []).length,
            releases: (state.releases || []).length,
            pendingCab: (state.releases || []).filter((r) => r.status === 'pending_cab').length,
            freezes: (state.freezeWindows || []).length,
            activeOverrides: (state.breakGlassOverrides || []).filter((o) => !o.revokedAt && Date.parse(o.expiresAt) > Date.now()).length,
            gateEvaluations: (state.gateEvaluations || []).length
          }
        });
      }

      if (method === 'PATCH' && pathname === '/api/workspace/portal-settings') {
        assertRole(authKey, ['admin']);
        const body = await readJsonBody(req);
        if (typeof body.name === 'string' && body.name.trim()) {
          state.workspace.name = body.name.trim();
        }
        if (typeof body.portalPinEnabled === 'boolean') {
          state.workspace.portalPinEnabled = body.portalPinEnabled;
        }
        if (typeof body.portalPin === 'string' && body.portalPin.trim().length >= 4) {
          state.workspace.portalPinHash = hashPin(body.portalPin.trim());
        }
        if (Number.isFinite(Number(body.cabSlaHours)) && Number(body.cabSlaHours) >= 1) {
          state.workspace.cabSlaHours = Number(body.cabSlaHours);
        }
        appendAudit(state, 'workspace.settings_updated', actor, 'workspace', state.workspace.slug, {
          portalPinEnabled: state.workspace.portalPinEnabled,
          cabSlaHours: state.workspace.cabSlaHours
        });
        persist();
        return sendJson(res, 200, {
          name: state.workspace.name,
          slug: state.workspace.slug,
          portalPinEnabled: state.workspace.portalPinEnabled,
          cabSlaHours: state.workspace.cabSlaHours
        });
      }

      // Services
      if (method === 'GET' && pathname === '/api/services') {
        return sendJson(res, 200, { services: state.services || [] });
      }

      if (method === 'POST' && pathname === '/api/services') {
        assertRole(authKey, ['admin', 'release_manager']);
        const body = await readJsonBody(req);
        if (!body.name || String(body.name).trim().length < 2) {
          return sendJson(res, 400, { code: 'INVALID_SERVICE', error: 'Service name is required' });
        }
        const slug = String(body.slug || body.name)
          .trim()
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, '-')
          .replace(/^-|-$/g, '');
        if ((state.services || []).some((s) => s.slug === slug)) {
          return sendJson(res, 409, { code: 'SERVICE_EXISTS', error: `Service slug "${slug}" already exists` });
        }
        const svc = {
          id: randomId('svc'),
          name: String(body.name).trim(),
          slug,
          tier: ['tier0_critical', 'tier1_standard', 'tier2_internal'].includes(body.tier) ? body.tier : 'tier1_standard',
          ownerTeam: String(body.ownerTeam || 'Engineering').trim(),
          repoUrl: String(body.repoUrl || '').trim(),
          currentProdVersion: String(body.currentProdVersion || 'v0.0.0').trim(),
          incidentLock: false,
          createdAt: new Date().toISOString()
        };
        state.services.push(svc);
        appendAudit(state, 'service.created', actor, 'service', svc.id, { name: svc.name, tier: svc.tier });
        persist();
        return sendJson(res, 201, { service: svc });
      }

      const svcPatchMatch = pathname.match(/^\/api\/services\/([^/]+)$/);
      if (method === 'PATCH' && svcPatchMatch) {
        assertRole(authKey, ['admin', 'release_manager', 'cab_approver']);
        const svc = (state.services || []).find((s) => s.id === svcPatchMatch[1]);
        if (!svc) return sendJson(res, 404, { code: 'SERVICE_NOT_FOUND', error: 'Service not found' });
        assertServiceScope(authKey, svc.id);
        const body = await readJsonBody(req);
        if (typeof body.incidentLock === 'boolean') svc.incidentLock = body.incidentLock;
        if (typeof body.tier === 'string' && ['tier0_critical', 'tier1_standard', 'tier2_internal'].includes(body.tier)) {
          svc.tier = body.tier;
        }
        if (typeof body.ownerTeam === 'string' && body.ownerTeam.trim()) svc.ownerTeam = body.ownerTeam.trim();
        appendAudit(state, 'service.updated', actor, 'service', svc.id, { incidentLock: svc.incidentLock, tier: svc.tier });
        persist();
        return sendJson(res, 200, { service: svc });
      }

      // Releases list & create
      if (method === 'GET' && pathname === '/api/releases') {
        const svcFilter = urlObj.searchParams.get('serviceId');
        const envFilter = urlObj.searchParams.get('environment');
        const statusFilter = urlObj.searchParams.get('status');
        let items = [...(state.releases || [])];
        if (svcFilter) items = items.filter((r) => r.serviceId === svcFilter);
        if (envFilter) items = items.filter((r) => r.environment === envFilter);
        if (statusFilter) items = items.filter((r) => r.status === statusFilter);
        const scopes = authKey.scopedServiceIds || ['*'];
        if (!scopes.includes('*')) {
          items = items.filter((r) => scopes.includes(r.serviceId));
        }
        items.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
        return sendJson(res, 200, {
          releases: items.map((r) => serializeRelease(r, authKey.role))
        });
      }

      if (method === 'POST' && pathname === '/api/releases') {
        assertRole(authKey, ['admin', 'release_manager', 'ci_gate']);
        const body = await readJsonBody(req);
        if (!body.serviceId || !body.version || !body.title) {
          return sendJson(res, 400, { code: 'INVALID_RELEASE', error: 'serviceId, version, and title are required' });
        }
        assertServiceScope(authKey, body.serviceId);
        const service = (state.services || []).find((s) => s.id === body.serviceId);
        if (!service) {
          return sendJson(res, 404, { code: 'SERVICE_NOT_FOUND', error: `Unknown serviceId: ${body.serviceId}` });
        }
        if (body.idempotencyKey) {
          const existing = (state.releases || []).find((r) => r.idempotencyKey === String(body.idempotencyKey));
          if (existing) {
            return sendJson(res, 200, { release: serializeRelease(existing, authKey.role), deduplicated: true });
          }
        }
        const nowIso = new Date().toISOString();
        const environment = ['dev', 'staging', 'production'].includes(body.environment) ? body.environment : 'production';
        const changeType = ['standard', 'feature', 'hotfix', 'db_migration', 'infra_security'].includes(body.changeType)
          ? body.changeType
          : 'feature';
        const blastRadius = ['single_service', 'multi_service', 'core_platform'].includes(body.blastRadius)
          ? body.blastRadius
          : 'single_service';

        const checklist = Array.isArray(body.checklist) && body.checklist.length > 0
          ? body.checklist.map((item) => ({
              id: randomId('chk'),
              key: String(item.key || randomId('k')),
              title: String(item.title || 'Check item'),
              required: item.required !== false,
              status: ['pending', 'passed', 'failed'].includes(item.status) ? item.status : 'pending',
              updatedAt: item.status === 'passed' ? nowIso : null,
              updatedBy: item.status === 'passed' ? actor : null,
              evidenceUrl: String(item.evidenceUrl || '')
            }))
          : buildDefaultChecklist(changeType, environment);

        const release = {
          id: randomId('rel'),
          idempotencyKey: body.idempotencyKey ? String(body.idempotencyKey) : null,
          serviceId: service.id,
          version: String(body.version).trim(),
          title: String(body.title).trim(),
          environment,
          changeType,
          blastRadius,
          linesChanged: Math.max(0, Number(body.linesChanged) || 0),
          breakingChange: Boolean(body.breakingChange),
          commitSha: String(body.commitSha || crypto.randomBytes(20).toString('hex')).trim(),
          authorEmail: String(body.authorEmail || body.createdBy || 'engineer@acme.io').trim().toLowerCase(),
          createdBy: String(body.authorEmail || body.createdBy || actor).trim().toLowerCase(),
          revision: 1,
          status: 'pending_cab',
          rollbackPlan: String(body.rollbackPlan || '').trim(),
          internalWhisperNotes: String(body.internalWhisperNotes || '').trim(),
          publicReleaseNotes: String(body.publicReleaseNotes || '').trim(),
          customerNotesPublished: Boolean(body.customerNotesPublished),
          checklist,
          cabApprovals: [],
          evidenceItems: [],
          firstCommitAt: body.firstCommitAt ? new Date(body.firstCommitAt).toISOString() : nowIso,
          createdAt: nowIso,
          updatedAt: nowIso,
          approvedAt: null,
          deployStartedAt: null,
          deployedAt: null,
          causedIncident: false,
          incidentDetectedAt: null,
          restoredAt: null,
          rollbackVerifiedAt: null,
          rollbackDurationSec: null,
          certificate: null
        };
        release.risk = computeReleaseRisk(release, service, state.releases || []);
        state.releases.push(release);
        appendAudit(state, 'release.created', actor, 'release', release.id, {
          serviceId: release.serviceId,
          version: release.version,
          environment: release.environment,
          riskScore: release.risk.score,
          riskTier: release.risk.tier
        });
        persist();
        await emitEvent('release.created', {
          releaseId: release.id,
          serviceId: release.serviceId,
          version: release.version,
          riskTier: release.risk.tier
        });
        return sendJson(res, 201, { release: serializeRelease(release, authKey.role) });
      }

      // CI/CD Global Gate Evaluate endpoint (by releaseId)
      if (method === 'POST' && pathname === '/api/gate/evaluate') {
        assertRole(authKey, ['admin', 'release_manager', 'cab_approver', 'ci_gate']);
        const body = await readJsonBody(req);
        const release = (state.releases || []).find((r) => r.id === body.releaseId);
        if (!release) {
          return sendJson(res, 404, { code: 'RELEASE_NOT_FOUND', error: 'Release not found' });
        }
        assertServiceScope(authKey, release.serviceId);
        const evaluation = evaluateReleaseGate(state, release, {
          at: body.at || null,
          ciRunId: body.ciRunId || null
        });
        appendAudit(state, evaluation.allowed ? 'gate.allowed' : 'gate.blocked', actor, 'release', release.id, {
          decision: evaluation.decision,
          blockers: evaluation.blockers.map((b) => b.code),
          ciRunId: evaluation.ciRunId
        });
        persist();
        await emitEvent(evaluation.allowed ? 'release.gate_allowed' : 'release.gate_blocked', {
          releaseId: release.id,
          version: release.version,
          decision: evaluation.decision,
          blockers: evaluation.blockers.map((b) => b.code)
        });
        const strict = body.strict === true || urlObj.searchParams.get('strict') === '1';
        return sendJson(res, strict && !evaluation.allowed ? 409 : 200, evaluation);
      }

      // Single release sub-routes
      const relMatch = pathname.match(/^\/api\/releases\/([^/]+)(\/.*)?$/);
      if (relMatch) {
        const relId = relMatch[1];
        const subPath = relMatch[2] || '';
        const release = (state.releases || []).find((r) => r.id === relId);
        if (!release) {
          return sendJson(res, 404, { code: 'RELEASE_NOT_FOUND', error: 'Release not found' });
        }
        assertServiceScope(authKey, release.serviceId);

        if (method === 'GET' && subPath === '') {
          const svc = (state.services || []).find((s) => s.id === release.serviceId) || null;
          release.risk = computeReleaseRisk(release, svc, state.releases || []);
          const cabStatus = computeCabQuorum(release, release.risk);
          return sendJson(res, 200, {
            release: serializeRelease(release, authKey.role),
            cabStatus
          });
        }

        if (method === 'PATCH' && subPath === '') {
          assertRole(authKey, ['admin', 'release_manager']);
          const body = await readJsonBody(req);
          let bumpedRevision = false;
          if (typeof body.title === 'string' && body.title.trim()) release.title = body.title.trim();
          if (typeof body.rollbackPlan === 'string') release.rollbackPlan = body.rollbackPlan.trim();
          if (typeof body.internalWhisperNotes === 'string') release.internalWhisperNotes = body.internalWhisperNotes.trim();
          if (typeof body.publicReleaseNotes === 'string') release.publicReleaseNotes = body.publicReleaseNotes.trim();
          if (typeof body.customerNotesPublished === 'boolean') release.customerNotesPublished = body.customerNotesPublished;
          if (body.resubmit === true && release.status === 'changes_requested') {
            release.revision += 1;
            release.status = 'pending_cab';
            release.certificate = null;
            bumpedRevision = true;
          }
          const svc = (state.services || []).find((s) => s.id === release.serviceId) || null;
          release.risk = computeReleaseRisk(release, svc, state.releases || []);
          release.updatedAt = new Date().toISOString();
          appendAudit(state, 'release.updated', actor, 'release', release.id, { bumpedRevision, revision: release.revision });
          persist();
          return sendJson(res, 200, { release: serializeRelease(release, authKey.role) });
        }

        const chkMatch = subPath.match(/^\/checklist\/([^/]+)$/);
        if (method === 'PATCH' && chkMatch) {
          assertRole(authKey, ['admin', 'release_manager', 'cab_approver', 'ci_gate']);
          const item = (release.checklist || []).find((i) => i.id === chkMatch[1] || i.key === chkMatch[1]);
          if (!item) return sendJson(res, 404, { code: 'CHECKLIST_ITEM_NOT_FOUND', error: 'Checklist item not found' });
          const body = await readJsonBody(req);
          if (['pending', 'passed', 'failed'].includes(body.status)) {
            item.status = body.status;
          }
          if (typeof body.evidenceUrl === 'string') item.evidenceUrl = body.evidenceUrl.trim();
          item.updatedAt = new Date().toISOString();
          item.updatedBy = actor;
          release.updatedAt = item.updatedAt;
          appendAudit(state, 'checklist.updated', actor, 'release', release.id, { key: item.key, status: item.status });
          persist();
          return sendJson(res, 200, { item, release: serializeRelease(release, authKey.role) });
        }

        if (method === 'POST' && subPath === '/evidence') {
          assertRole(authKey, ['admin', 'release_manager', 'ci_gate']);
          const body = await readJsonBody(req);
          if (!body.label || typeof body.content !== 'string') {
            return sendJson(res, 400, { code: 'INVALID_EVIDENCE', error: 'label and string content are required' });
          }
          const activeVaultKey = state.vaultKeys[0];
          const evId = randomId('evd');
          const aad = `release:${release.id}:evidence:${evId}`;
          const envelope = encryptVaultBlob(body.content, activeVaultKey, aad);
          const item = {
            id: evId,
            label: String(body.label).trim(),
            kind: String(body.kind || 'ci_artifact').trim(),
            sha256: sha256Hex(body.content),
            envelope,
            uploadedBy: actor,
            uploadedAt: new Date().toISOString()
          };
          release.evidenceItems.push(item);
          appendAudit(state, 'evidence.uploaded', actor, 'release', release.id, { evidenceId: evId, kind: item.kind, kid: activeVaultKey.kid });
          persist();
          return sendJson(res, 201, {
            evidence: {
              id: item.id,
              label: item.label,
              kind: item.kind,
              sha256: item.sha256,
              kid: activeVaultKey.kid,
              uploadedBy: item.uploadedBy,
              uploadedAt: item.uploadedAt
            }
          });
        }

        const evDecMatch = subPath.match(/^\/evidence\/([^/]+)\/decrypt$/);
        if (method === 'GET' && evDecMatch) {
          assertRole(authKey, ['admin', 'cab_approver']);
          const item = (release.evidenceItems || []).find((e) => e.id === evDecMatch[1]);
          if (!item) return sendJson(res, 404, { code: 'EVIDENCE_NOT_FOUND', error: 'Evidence item not found' });
          const aad = `release:${release.id}:evidence:${item.id}`;
          const content = decryptVaultBlob(item.envelope, state.vaultKeys, aad);
          appendAudit(state, 'evidence.decrypted', actor, 'release', release.id, { evidenceId: item.id });
          persist();
          return sendJson(res, 200, {
            id: item.id,
            label: item.label,
            kind: item.kind,
            sha256: item.sha256,
            kid: item.envelope.kid,
            content
          });
        }

        if (method === 'POST' && subPath === '/cab/decide') {
          assertRole(authKey, ['admin', 'cab_approver']);
          const body = await readJsonBody(req);
          const result = recordCabDecision(state, release, {
            approver: body.approver || authKey.name,
            approverEmail: body.approverEmail || body.approver,
            approverRole: body.approverRole || 'engineering',
            decision: body.decision,
            comment: body.comment || ''
          });
          appendAudit(state, `cab.${body.decision}`, body.approverEmail || actor, 'release', release.id, {
            role: body.approverRole || 'engineering',
            quorumMet: result.cabStatus.quorumMet,
            certificateFingerprint: result.certificate ? result.certificate.fingerprint : null
          });
          persist();
          await emitEvent(body.decision === 'approved' ? 'cab.approved' : 'cab.rejected', {
            releaseId: release.id,
            version: release.version,
            approverEmail: result.vote.approverEmail,
            quorumMet: result.cabStatus.quorumMet
          });
          return sendJson(res, 200, {
            vote: result.vote,
            cabStatus: result.cabStatus,
            releaseStatus: release.status,
            certificate: result.certificate
          });
        }

        if (method === 'POST' && subPath === '/cab/invite') {
          assertRole(authKey, ['admin', 'release_manager']);
          const body = await readJsonBody(req);
          if (!body.approverEmail) {
            return sendJson(res, 400, { code: 'APPROVER_EMAIL_REQUIRED', error: 'approverEmail is required' });
          }
          const signed = signToken(
            {
              releaseId: release.id,
              approverName: String(body.approverName || body.approverEmail),
              approverEmail: String(body.approverEmail).trim().toLowerCase(),
              approverRole: String(body.approverRole || 'engineering')
            },
            state.workspace.tokenSecret,
            Number(body.ttlSeconds) || 86400 * 3,
            'RFCA1'
          );
          appendAudit(state, 'cab.invite_issued', actor, 'release', release.id, {
            approverEmail: signed.payload.approverEmail,
            approverRole: signed.payload.approverRole,
            jti: signed.payload.jti
          });
          persist();
          return sendJson(res, 201, {
            token: signed.token,
            jti: signed.payload.jti,
            portalPath: `/portal?cabToken=${encodeURIComponent(signed.token)}`,
            expiresAt: new Date(signed.payload.exp * 1000).toISOString()
          });
        }

        if (method === 'POST' && subPath === '/gate') {
          assertRole(authKey, ['admin', 'release_manager', 'cab_approver', 'ci_gate']);
          const body = await readJsonBody(req);
          const evaluation = evaluateReleaseGate(state, release, {
            at: body.at || null,
            ciRunId: body.ciRunId || null
          });
          appendAudit(state, evaluation.allowed ? 'gate.allowed' : 'gate.blocked', actor, 'release', release.id, {
            decision: evaluation.decision,
            blockers: evaluation.blockers.map((b) => b.code)
          });
          persist();
          await emitEvent(evaluation.allowed ? 'release.gate_allowed' : 'release.gate_blocked', {
            releaseId: release.id,
            version: release.version,
            decision: evaluation.decision,
            blockers: evaluation.blockers.map((b) => b.code)
          });
          const strict = body.strict === true || urlObj.searchParams.get('strict') === '1';
          return sendJson(res, strict && !evaluation.allowed ? 409 : 200, evaluation);
        }

        if (method === 'POST' && subPath === '/deploy') {
          assertRole(authKey, ['admin', 'release_manager', 'ci_gate']);
          const body = await readJsonBody(req);
          const evaluation = evaluateReleaseGate(state, release, { at: body.at || null, ciRunId: body.ciRunId || null });
          if (!evaluation.allowed) {
            return sendJson(res, 409, {
              code: 'RELEASE_GATE_BLOCKED',
              error: 'Deployment blocked by ReleaseForge CI/CD Readiness Gate',
              evaluation
            });
          }
          const outcome = body.outcome === 'failed' ? 'failed' : 'deployed';
          const nowIso = body.deployedAt ? new Date(body.deployedAt).toISOString() : new Date().toISOString();
          release.deployStartedAt = body.deployStartedAt ? new Date(body.deployStartedAt).toISOString() : nowIso;
          release.deployedAt = nowIso;
          release.status = outcome;
          release.updatedAt = nowIso;
          if (outcome === 'failed') {
            release.causedIncident = true;
            release.incidentDetectedAt = nowIso;
          } else if (release.environment === 'production') {
            const svc = (state.services || []).find((s) => s.id === release.serviceId);
            if (svc) svc.currentProdVersion = release.version;
          }
          appendAudit(state, `release.${outcome}`, actor, 'release', release.id, {
            version: release.version,
            environment: release.environment,
            certificateFingerprint: release.certificate ? release.certificate.fingerprint : null
          });
          persist();
          await emitEvent(outcome === 'deployed' ? 'release.deployed' : 'release.failed', {
            releaseId: release.id,
            serviceId: release.serviceId,
            version: release.version,
            environment: release.environment
          });
          return sendJson(res, 200, {
            release: serializeRelease(release, authKey.role),
            evaluation
          });
        }

        if (method === 'POST' && subPath === '/rollback') {
          assertRole(authKey, ['admin', 'release_manager', 'cab_approver', 'ci_gate']);
          const body = await readJsonBody(req);
          const nowIso = body.restoredAt ? new Date(body.restoredAt).toISOString() : new Date().toISOString();
          release.status = 'rolled_back';
          release.causedIncident = true;
          if (!release.incidentDetectedAt) {
            release.incidentDetectedAt = body.incidentDetectedAt
              ? new Date(body.incidentDetectedAt).toISOString()
              : (release.deployedAt || nowIso);
          }
          release.restoredAt = nowIso;
          release.rollbackReason = String(body.reason || 'Production regression rollback').trim();
          if (body.verified === true) {
            release.rollbackVerifiedAt = nowIso;
            release.rollbackDurationSec = Math.max(
              0,
              Math.round((Date.parse(nowIso) - Date.parse(release.incidentDetectedAt)) / 1000)
            );
          }
          release.updatedAt = nowIso;
          appendAudit(state, 'release.rolled_back', actor, 'release', release.id, {
            reason: release.rollbackReason,
            verified: Boolean(release.rollbackVerifiedAt)
          });
          persist();
          await emitEvent('release.rolled_back', {
            releaseId: release.id,
            serviceId: release.serviceId,
            version: release.version,
            reason: release.rollbackReason
          });
          return sendJson(res, 200, { release: serializeRelease(release, authKey.role) });
        }

        if (method === 'POST' && subPath === '/rollback/verify') {
          assertRole(authKey, ['admin', 'release_manager', 'cab_approver']);
          if (release.status !== 'rolled_back') {
            return sendJson(res, 409, { code: 'NOT_ROLLED_BACK', error: 'Release is not in rolled_back state' });
          }
          const body = await readJsonBody(req);
          const nowIso = body.verifiedAt ? new Date(body.verifiedAt).toISOString() : new Date().toISOString();
          release.rollbackVerifiedAt = nowIso;
          release.rollbackVerifiedBy = actor;
          release.rollbackVerificationNotes = String(body.notes || 'Post-rollback health checks green').trim();
          if (!release.restoredAt) release.restoredAt = nowIso;
          release.rollbackDurationSec = Math.max(
            0,
            Math.round((Date.parse(release.restoredAt) - Date.parse(release.incidentDetectedAt || release.deployedAt || nowIso)) / 1000)
          );
          release.updatedAt = nowIso;
          appendAudit(state, 'rollback.verified', actor, 'release', release.id, {
            rollbackDurationSec: release.rollbackDurationSec,
            notes: release.rollbackVerificationNotes
          });
          persist();
          return sendJson(res, 200, { release: serializeRelease(release, authKey.role) });
        }
      }

      // Certificate offline-compatible verification endpoint
      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const result = verifyEd25519Certificate(body.certificate, getJwksPublic(state), 'RFGR1');
        return sendJson(res, result.valid ? 200 : 400, result);
      }

      // Freeze Calendar & Break-Glass Overrides
      if (method === 'GET' && pathname === '/api/freezes') {
        const at = urlObj.searchParams.get('at') || null;
        const env = urlObj.searchParams.get('environment') || 'production';
        const serviceId = urlObj.searchParams.get('serviceId') || null;
        return sendJson(res, 200, {
          status: evaluateFreezeStatus(state, { environment: env, serviceId, at }),
          freezeWindows: state.freezeWindows || [],
          breakGlassOverrides: state.breakGlassOverrides || []
        });
      }

      if (method === 'POST' && pathname === '/api/freezes') {
        assertRole(authKey, ['admin', 'cab_approver']);
        const body = await readJsonBody(req);
        const fw = createFreezeWindow(state, body, actor);
        appendAudit(state, 'freeze.created', actor, 'freeze', fw.id, { name: fw.name, type: fw.type, severity: fw.severity });
        persist();
        await emitEvent('freeze.activated', { freezeId: fw.id, name: fw.name, environments: fw.environments });
        return sendJson(res, 201, { freezeWindow: fw });
      }

      const freezePatchMatch = pathname.match(/^\/api\/freezes\/([^/]+)$/);
      if (method === 'PATCH' && freezePatchMatch && freezePatchMatch[1] !== 'override') {
        assertRole(authKey, ['admin', 'cab_approver']);
        const fw = (state.freezeWindows || []).find((f) => f.id === freezePatchMatch[1]);
        if (!fw) return sendJson(res, 404, { code: 'FREEZE_NOT_FOUND', error: 'Freeze window not found' });
        const body = await readJsonBody(req);
        if (typeof body.enabled === 'boolean') fw.enabled = body.enabled;
        if (typeof body.name === 'string' && body.name.trim()) fw.name = body.name.trim();
        if (typeof body.reason === 'string') fw.reason = body.reason.trim();
        appendAudit(state, 'freeze.updated', actor, 'freeze', fw.id, { enabled: fw.enabled });
        persist();
        return sendJson(res, 200, { freezeWindow: fw });
      }

      if (method === 'POST' && pathname === '/api/freezes/override') {
        assertRole(authKey, ['admin']);
        const body = await readJsonBody(req);
        const override = grantBreakGlassOverride(state, body, actor);
        appendAudit(state, 'freeze.override_granted', actor, 'override', override.id, {
          incidentRef: override.incidentRef,
          environment: override.environment,
          releaseId: override.releaseId,
          expiresAt: override.expiresAt
        });
        persist();
        await emitEvent('freeze.override_granted', {
          overrideId: override.id,
          incidentRef: override.incidentRef,
          expiresAt: override.expiresAt
        });
        return sendJson(res, 201, { override });
      }

      const ovRevokeMatch = pathname.match(/^\/api\/freezes\/override\/([^/]+)\/revoke$/);
      if (method === 'POST' && ovRevokeMatch) {
        assertRole(authKey, ['admin']);
        const ov = (state.breakGlassOverrides || []).find((o) => o.id === ovRevokeMatch[1]);
        if (!ov) return sendJson(res, 404, { code: 'OVERRIDE_NOT_FOUND', error: 'Break-glass override not found' });
        ov.revokedAt = new Date().toISOString();
        appendAudit(state, 'freeze.override_revoked', actor, 'override', ov.id, {});
        persist();
        return sendJson(res, 200, { override: ov });
      }

      // DORA Metrics & Governance Sweep
      if (method === 'GET' && pathname === '/api/dora') {
        const days = Number(urlObj.searchParams.get('days')) || 30;
        const environment = urlObj.searchParams.get('environment') || 'production';
        const serviceId = urlObj.searchParams.get('serviceId') || null;
        return sendJson(res, 200, computeDoraMetrics(state, { days, environment, serviceId }));
      }

      if (method === 'POST' && pathname === '/api/radar/tick') {
        assertRole(authKey, ['admin', 'release_manager', 'cab_approver']);
        const body = await readJsonBody(req);
        const result = runGovernanceSweep(state, {
          now: body.now || null,
          cabSlaHours: Number(body.cabSlaHours) || state.workspace.cabSlaHours || 24,
          cooldownHours: Number(body.cooldownHours) || 24
        });
        if (result.emittedCount > 0) {
          appendAudit(state, 'governance.sweep_alerts', actor, 'workspace', state.workspace.slug, {
            emittedCount: result.emittedCount,
            suppressedCount: result.suppressedCount
          });
          persist();
          for (const alert of result.emitted) {
            await emitEvent('governance.alert', alert);
          }
        } else {
          persist();
        }
        return sendJson(res, 200, result);
      }

      // API Keys, Token Revocation & Crypto Rotation
      if (method === 'GET' && pathname === '/api/keys') {
        assertRole(authKey, ['admin']);
        return sendJson(res, 200, {
          apiKeys: (state.apiKeys || []).map((k) => ({
            id: k.id,
            name: k.name,
            role: k.role,
            prefix: k.prefix,
            scopedServiceIds: k.scopedServiceIds || ['*'],
            enabled: k.enabled,
            createdAt: k.createdAt
          }))
        });
      }

      if (method === 'POST' && pathname === '/api/keys') {
        assertRole(authKey, ['admin']);
        const body = await readJsonBody(req);
        const role = ['admin', 'cab_approver', 'release_manager', 'ci_gate', 'observer'].includes(body.role)
          ? body.role
          : 'release_manager';
        const gen = generateApiKey(role);
        const keyRecord = {
          id: randomId('key'),
          name: String(body.name || `${role} key`).trim(),
          role: gen.role,
          prefix: gen.prefix,
          hash: gen.hash,
          scopedServiceIds: Array.isArray(body.scopedServiceIds) && body.scopedServiceIds.length > 0
            ? body.scopedServiceIds.map((s) => String(s))
            : ['*'],
          enabled: true,
          createdAt: new Date().toISOString()
        };
        state.apiKeys.push(keyRecord);
        appendAudit(state, 'apikey.created', actor, 'apikey', keyRecord.id, { role: keyRecord.role, scopedServiceIds: keyRecord.scopedServiceIds });
        persist();
        return sendJson(res, 201, {
          apiKey: {
            id: keyRecord.id,
            name: keyRecord.name,
            role: keyRecord.role,
            prefix: keyRecord.prefix,
            scopedServiceIds: keyRecord.scopedServiceIds,
            rawKey: gen.raw
          }
        });
      }

      const keyRevokeMatch = pathname.match(/^\/api\/keys\/([^/]+)\/revoke$/);
      if (method === 'POST' && keyRevokeMatch) {
        assertRole(authKey, ['admin']);
        const keyRecord = (state.apiKeys || []).find((k) => k.id === keyRevokeMatch[1]);
        if (!keyRecord) return sendJson(res, 404, { code: 'KEY_NOT_FOUND', error: 'API key not found' });
        keyRecord.enabled = false;
        appendAudit(state, 'apikey.revoked', actor, 'apikey', keyRecord.id, {});
        persist();
        return sendJson(res, 200, { revoked: true, id: keyRecord.id });
      }

      if (method === 'POST' && pathname === '/api/tokens/revoke') {
        assertRole(authKey, ['admin', 'cab_approver']);
        const body = await readJsonBody(req);
        if (!body.jti) return sendJson(res, 400, { code: 'JTI_REQUIRED', error: 'jti is required' });
        if (!state.revokedJtis.includes(String(body.jti))) {
          state.revokedJtis.push(String(body.jti));
        }
        appendAudit(state, 'token.revoked', actor, 'token', String(body.jti), {});
        persist();
        return sendJson(res, 200, { revoked: true, jti: String(body.jti) });
      }

      if (method === 'POST' && pathname === '/api/crypto/rotate-signing-key') {
        assertRole(authKey, ['admin']);
        const newKey = generateEd25519Keypair();
        state.signingKeys.unshift(newKey);
        appendAudit(state, 'crypto.signing_key_rotated', actor, 'jwks', newKey.kid, { totalKeys: state.signingKeys.length });
        persist();
        return sendJson(res, 200, {
          activeKid: newKey.kid,
          totalKeys: state.signingKeys.length,
          jwks: getJwksPublic(state)
        });
      }

      if (method === 'POST' && pathname === '/api/crypto/rotate-vault-key') {
        assertRole(authKey, ['admin']);
        const newVaultKey = generateVaultKey();
        state.vaultKeys.unshift(newVaultKey);
        let rewrappedCount = 0;
        for (const rel of state.releases || []) {
          for (const ev of rel.evidenceItems || []) {
            const aad = `release:${rel.id}:evidence:${ev.id}`;
            const plaintext = decryptVaultBlob(ev.envelope, state.vaultKeys, aad);
            ev.envelope = encryptVaultBlob(plaintext, newVaultKey, aad);
            rewrappedCount += 1;
          }
        }
        appendAudit(state, 'crypto.vault_key_rotated', actor, 'vault', newVaultKey.kid, { rewrappedCount });
        persist();
        return sendJson(res, 200, {
          activeVaultKid: newVaultKey.kid,
          rewrappedCount,
          totalVaultKeys: state.vaultKeys.length
        });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        assertRole(authKey, ['admin', 'release_manager', 'observer']);
        return sendJson(res, 200, {
          webhooks: (state.webhooks || []).map((w) => ({
            id: w.id,
            url: w.url,
            format: w.format,
            events: w.events,
            enabled: w.enabled,
            hasGraceSecret: Boolean(w.previousSecret && w.previousSecretExpiresAt && Date.parse(w.previousSecretExpiresAt) > Date.now()),
            createdAt: w.createdAt
          })),
          deliveries: (state.webhookDeliveries || []).slice(-50).reverse()
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        assertRole(authKey, ['admin']);
        const body = await readJsonBody(req);
        const allowLoopback = Boolean(options.allowLoopbackWebhooks ?? state.workspace?.allowLoopbackWebhooks);
        let safeUrl;
        try {
          safeUrl = assertSafeWebhookUrl(body.url, { allowLoopback });
        } catch (err) {
          return sendJson(res, 400, { code: 'SSRF_BLOCKED', error: err.message });
        }
        const secret = `whsec_${crypto.randomBytes(20).toString('hex')}`;
        const wh = {
          id: randomId('whk'),
          url: safeUrl,
          format: ['json', 'slack', 'discord'].includes(body.format) ? body.format : 'json',
          events: Array.isArray(body.events) && body.events.length > 0 ? body.events.map(String) : ['*'],
          secret,
          previousSecret: null,
          previousSecretExpiresAt: null,
          enabled: body.enabled !== false,
          createdAt: new Date().toISOString()
        };
        state.webhooks.push(wh);
        appendAudit(state, 'webhook.created', actor, 'webhook', wh.id, { url: wh.url, format: wh.format });
        persist();
        return sendJson(res, 201, {
          webhook: { id: wh.id, url: wh.url, format: wh.format, events: wh.events, enabled: wh.enabled, secret }
        });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        assertRole(authKey, ['admin']);
        const wh = (state.webhooks || []).find((w) => w.id === whRotateMatch[1]);
        if (!wh) return sendJson(res, 404, { code: 'WEBHOOK_NOT_FOUND', error: 'Webhook not found' });
        const graceHours = 24;
        wh.previousSecret = wh.secret;
        wh.previousSecretExpiresAt = new Date(Date.now() + graceHours * 3600 * 1000).toISOString();
        wh.secret = `whsec_${crypto.randomBytes(20).toString('hex')}`;
        appendAudit(state, 'webhook.secret_rotated', actor, 'webhook', wh.id, { graceHours });
        persist();
        return sendJson(res, 200, {
          id: wh.id,
          secret: wh.secret,
          previousSecretExpiresAt: wh.previousSecretExpiresAt
        });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        assertRole(authKey, ['admin', 'release_manager']);
        const oldDel = (state.webhookDeliveries || []).find((d) => d.id === whReplayMatch[1]);
        if (!oldDel) return sendJson(res, 404, { code: 'DELIVERY_NOT_FOUND', error: 'Webhook delivery not found' });
        const wh = (state.webhooks || []).find((w) => w.id === oldDel.webhookId);
        if (!wh) return sendJson(res, 404, { code: 'WEBHOOK_NOT_FOUND', error: 'Parent webhook not found' });
        const replayed = await deliverSingleWebhook(state, wh, oldDel.event, oldDel.payload, {
          allowLoopback: Boolean(options.allowLoopbackWebhooks ?? state.workspace?.allowLoopbackWebhooks)
        });
        appendAudit(state, 'webhook.replayed', actor, 'webhook', wh.id, { originalDeliveryId: oldDel.id, newDeliveryId: replayed.id });
        persist();
        return sendJson(res, 200, { delivery: replayed });
      }

      // Audit & Exports
      if (method === 'GET' && pathname === '/api/audit') {
        const verification = verifyAuditChain(state.auditLog || []);
        return sendJson(res, 200, {
          verification,
          entries: (state.auditLog || []).slice(-100).reverse()
        });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        return sendJson(res, 200, verifyAuditChain(state.auditLog || []));
      }

      if (method === 'GET' && pathname === '/api/export/releases.csv') {
        return sendBuffer(res, 200, exportReleasesCsv(state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="releaseforge-releases.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/export/dora.csv') {
        const days = Number(urlObj.searchParams.get('days')) || 30;
        return sendBuffer(res, 200, exportDoraCsv(state, days), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="releaseforge-dora.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/export/audit.csv') {
        return sendBuffer(res, 200, exportAuditCsv(state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="releaseforge-audit.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/export/soc2-pack.html') {
        const mode = urlObj.searchParams.get('mode') === 'public' ? 'public' : 'executive';
        const html = renderSoc2EvidenceHtml(state, { mode, days: Number(urlObj.searchParams.get('days')) || 30 });
        return sendText(res, 200, html, 'text/html; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/export/forensic.json') {
        assertRole(authKey, ['admin', 'cab_approver', 'observer']);
        return sendJson(res, 200, buildForensicBundle(state));
      }

      return sendJson(res, 404, { code: 'NOT_FOUND', error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      const status = err.statusCode || 500;
      return sendJson(res, status, {
        code: err.code || 'INTERNAL_ERROR',
        error: err.message || 'Internal Server Error'
      });
    }
  });

  function closeServer() {
    sseHub.closeAll();
    if (typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
    return new Promise((resolve) => server.close(() => resolve()));
  }

  return { server, state, store, sseHub, closeServer };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3333);
  const host = process.env.HOST || '127.0.0.1';
  const { server } = createReleaseForgeServer({
    allowLoopbackWebhooks: process.env.ALLOW_LOOPBACK_WEBHOOKS === '1'
  });
  server.listen(port, host, () => {
    console.log(`[ReleaseForge] SOC2 CC8.1 CI/CD Release Gate & DORA Studio running at http://${host}:${port}`);
  });
}

module.exports = { createReleaseForgeServer };
