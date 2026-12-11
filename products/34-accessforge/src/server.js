'use strict';

const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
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
const { createInitialState, DEMO_ADMIN_KEY } = require('./seed');
const {
  findIdentity,
  findApplication,
  scoreEntitlement,
  scanAllSodViolations,
  detectOrphansAndDormant
} = require('./sod-engine');
const {
  createUarCampaign,
  summarizeCampaign,
  decideReviewItem,
  executeRevocationTicket,
  certifyCampaign
} = require('./uar-engine');
const {
  requestJitElevation,
  decideJitGrant,
  revokeJitGrant,
  reapExpiredJitGrants,
  runGovernanceSweep
} = require('./jit-engine');
const {
  computeAccessPosture,
  exportEntitlementsCsv,
  exportCampaignItemsCsv,
  exportJitGrantsCsv,
  exportRevocationsCsv,
  renderSoc2EvidencePackHtml,
  renderPrometheusMetrics,
  buildForensicBundle
} = require('./exporters');
const { dispatchWebhookEvent, deliverSingleWebhook } = require('./webhook-engine');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 1024 * 1024; // 1MB

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

function applySecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
  );
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body)
  });
  res.end(body);
}

function sendText(res, statusCode, contentType, text, extraHeaders = {}) {
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Content-Length': Buffer.byteLength(text, 'utf8'),
    ...extraHeaders
  });
  res.end(text);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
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
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(sanitizeObject(JSON.parse(raw)));
      } catch {
        const err = new Error('Invalid JSON request body');
        err.statusCode = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function createApp(options = {}) {
  const dataFile = options.dataFile !== undefined ? options.dataFile : path.join(__dirname, '..', 'data', 'accessforge-state.json');
  const store = new AtomicJsonStore(dataFile, () =>
    createInitialState({
      allowLoopbackWebhooks: Boolean(options.allowLoopbackWebhooks),
      portalSecret: options.portalSecret
    })
  );
  const state = store.load();
  if (options.allowLoopbackWebhooks !== undefined) {
    state.workspace.allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  }
  const sseHub = new SseHub();

  function save() {
    store.save();
  }

  function authenticate(req, urlObj) {
    const authHeader = String(req.headers.authorization || '');
    const apiKeyHeader = String(req.headers['x-api-key'] || '');
    const queryKey = String(urlObj.searchParams.get('api_key') || '');
    let token = '';
    if (authHeader.toLowerCase().startsWith('bearer ')) {
      token = authHeader.slice(7).trim();
    } else if (apiKeyHeader) {
      token = apiKeyHeader.trim();
    } else if (queryKey) {
      token = queryKey.trim();
    }
    if (!token) return null;
    const hash = sha256Hex(token);
    const matched = (state.apiKeys || []).find((k) => k.enabled !== false && k.hash === hash);
    if (!matched) return null;
    return {
      keyId: matched.id,
      role: matched.role,
      name: matched.name,
      actorEmail: matched.actorEmail || `${matched.role}@${state.workspace?.domain || 'local'}`
    };
  }

  function requireRole(auth, allowedRoles) {
    if (!auth) {
      const err = new Error('Authentication required (provide Bearer API key or X-API-Key)');
      err.statusCode = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    if (allowedRoles && !allowedRoles.includes(auth.role)) {
      const err = new Error(`Role "${auth.role}" is forbidden for this operation (requires: ${allowedRoles.join(', ')})`);
      err.statusCode = 403;
      err.code = 'FORBIDDEN';
      throw err;
    }
  }

  function serveStatic(res, relFile) {
    const safeName = path.basename(relFile);
    const fullPath = path.join(PUBLIC_DIR, safeName);
    if (!fs.existsSync(fullPath)) {
      return sendJson(res, 404, { error: 'Not found' });
    }
    const ext = path.extname(safeName);
    const content = fs.readFileSync(fullPath, 'utf8');
    const headers = {
      'Content-Type': MIME_TYPES[ext] || 'text/plain; charset=utf-8',
      'Content-Length': Buffer.byteLength(content, 'utf8'),
      'Cache-Control': 'no-cache'
    };
    if (safeName === 'widget.js') {
      headers['Access-Control-Allow-Origin'] = '*';
      headers['Cross-Origin-Resource-Policy'] = 'cross-origin';
    }
    res.writeHead(200, headers);
    res.end(content);
  }

  async function emitDomainEvent(eventName, data) {
    sseHub.broadcast(eventName, data);
    await dispatchWebhookEvent(state, eventName, data, {
      allowLoopback: Boolean(state.workspace?.allowLoopbackWebhooks)
    });
  }

  function publicJwksPayload() {
    return {
      keys: (state.signingKeys || []).map((k) => ({
        kid: k.kid,
        kty: k.kty || 'OKP',
        crv: k.crv || 'Ed25519',
        alg: k.alg || 'EdDSA',
        use: k.use || 'sig',
        x: k.x,
        active: k.kid === state.activeSigningKid,
        createdAt: k.createdAt
      }))
    };
  }

  function getManagerPortalSession(token, pin) {
    const verified = verifyToken(token, state.portalSecret, state.revokedPortalJtis, 'AFMC1');
    if (!verified.valid) {
      const err = new Error(verified.error || 'Invalid manager portal token');
      err.statusCode = verified.code === 'TOKEN_REVOKED' ? 401 : 401;
      err.code = verified.code || 'TOKEN_INVALID';
      throw err;
    }
    const linkRec = (state.portalLinks || []).find((l) => l.jti === verified.payload.jti);
    if (linkRec && linkRec.pinRequired) {
      if (!pin || !verifyPin(pin, linkRec.pinHash)) {
        const err = new Error('Invalid or missing Manager Portal PIN');
        err.statusCode = 403;
        err.code = 'INVALID_PIN';
        throw err;
      }
    }
    const campaign = (state.campaigns || []).find((c) => c.id === verified.payload.campaignId);
    if (!campaign) {
      const err = new Error('Campaign associated with portal link not found');
      err.statusCode = 404;
      err.code = 'CAMPAIGN_NOT_FOUND';
      throw err;
    }
    const reviewerEmail = String(verified.payload.reviewerEmail || '').toLowerCase();
    // Strict Zero-Leakage Scoping: return ONLY items assigned to this manager
    const myItems = (campaign.items || [])
      .filter((i) => String(i.reviewerEmail || '').toLowerCase() === reviewerEmail)
      .map((i) => ({
        id: i.id,
        userName: i.userName,
        userEmail: i.userEmail,
        userDepartment: i.userDepartment,
        identityStatus: i.identityStatus,
        appName: i.appName,
        appCriticality: i.appCriticality,
        role: i.role,
        privilegeLevel: i.privilegeLevel,
        riskScore: i.riskScore,
        riskTier: i.riskTier,
        orphaned: i.orphaned,
        dormant: i.dormant,
        flags: i.flags,
        sodConflicts: i.sodConflicts,
        decision: i.decision,
        downgradeToRole: i.downgradeToRole,
        justification: i.justification,
        decidedAt: i.decidedAt,
        rubberStampFlagged: i.rubberStampFlagged
      }));

    return {
      payload: verified.payload,
      campaign: {
        id: campaign.id,
        name: campaign.name,
        quarter: campaign.quarter,
        framework: campaign.framework,
        status: campaign.status,
        dueAt: campaign.dueAt
      },
      reviewer: {
        email: reviewerEmail,
        name: verified.payload.reviewerName || reviewerEmail
      },
      items: myItems,
      progress: {
        total: myItems.length,
        decided: myItems.filter((x) => x.decision !== 'pending').length,
        pending: myItems.filter((x) => x.decision === 'pending').length
      }
    };
  }

  async function handleRequest(req, res) {
    applySecurityHeaders(res);
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();

    try {
      // Static UI routes
      if (method === 'GET') {
        if (pathname === '/' || pathname === '/index.html') return serveStatic(res, 'index.html');
        if (pathname === '/portal' || pathname === '/portal.html') return serveStatic(res, 'portal.html');
        if (pathname === '/app.js') return serveStatic(res, 'app.js');
        if (pathname === '/portal.js') return serveStatic(res, 'portal.js');
        if (pathname === '/styles.css') return serveStatic(res, 'styles.css');
        if (pathname === '/widget.js') return serveStatic(res, 'widget.js');
      }

      // Public Health, JWKS, Metrics & Zero-Leakage Posture Badge
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          service: 'accessforge',
          version: '1.0.0',
          workspace: state.workspace?.name,
          ts: new Date().toISOString()
        });
      }

      if (method === 'GET' && pathname === '/api/jwks.json') {
        res.setHeader('Access-Control-Allow-Origin', '*');
        return sendJson(res, 200, publicJwksPayload());
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        res.setHeader('Access-Control-Allow-Origin', '*');
        const posture = computeAccessPosture(state);
        return sendJson(res, 200, {
          workspaceName: state.workspace?.name || 'AccessForge',
          complianceScore: posture.complianceScore,
          postureGrade: posture.postureGrade,
          zspRatioPct: posture.zspRatioPct,
          certifiedCampaignsCount: posture.certifiedCampaignsCount,
          lastCertifiedCampaign: posture.lastCertifiedCampaign
            ? {
                quarter: posture.lastCertifiedCampaign.quarter,
                completedAt: posture.lastCertifiedCampaign.completedAt,
                fingerprint: posture.lastCertifiedCampaign.fingerprint
              }
            : null,
          activeSigningKid: state.activeSigningKid,
          evaluatedAt: posture.evaluatedAt
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', renderPrometheusMetrics(state));
      }

      // Zero-Leakage PIN-Gated Manager Certification Portal API
      if (method === 'POST' && pathname === '/api/portal/manager/unlock') {
        const body = await readJsonBody(req);
        const session = getManagerPortalSession(body.token, body.pin);
        return sendJson(res, 200, {
          workspaceName: state.workspace?.name,
          campaign: session.campaign,
          reviewer: session.reviewer,
          progress: session.progress,
          items: session.items
        });
      }

      if (method === 'POST' && pathname === '/api/portal/manager/decide') {
        const body = await readJsonBody(req);
        const session = getManagerPortalSession(body.token, body.pin);
        const ownsItem = session.items.some((i) => i.id === body.itemId);
        if (!ownsItem) {
          const err = new Error('Forbidden: review item is not assigned to this manager portal token');
          err.statusCode = 403;
          err.code = 'ITEM_NOT_ASSIGNED';
          throw err;
        }
        const result = decideReviewItem(
          state,
          session.campaign.id,
          body.itemId,
          body,
          session.reviewer.email,
          session.reviewer.email
        );
        save();
        await emitDomainEvent('uar.item_decided', {
          campaignId: session.campaign.id,
          itemId: result.item.id,
          decision: result.item.decision,
          reviewer: session.reviewer.email,
          source: 'manager_portal'
        });
        const refreshed = getManagerPortalSession(body.token, body.pin);
        return sendJson(res, 200, {
          item: result.item,
          revocationTicketId: result.revocationTicket ? result.revocationTicket.id : null,
          progress: refreshed.progress,
          items: refreshed.items
        });
      }

      // All remaining /api/* endpoints require valid RBAC API Key
      const auth = authenticate(req, urlObj);

      if (method === 'GET' && pathname === '/api/events') {
        requireRole(auth, ['admin', 'security_lead', 'reviewer', 'it_operator', 'observer']);
        sseHub.subscribe(res, { role: auth.role, keyId: auth.keyId });
        return;
      }

      if (method === 'GET' && pathname === '/api/overview') {
        requireRole(auth, ['admin', 'security_lead', 'reviewer', 'it_operator', 'observer']);
        const expired = reapExpiredJitGrants(state);
        if (expired.length > 0) save();
        const posture = computeAccessPosture(state);
        const { orphaned, dormant, mfaGaps } = detectOrphansAndDormant(state);
        const sodViolations = scanAllSodViolations(state);
        const auditStatus = verifyAuditChain(state.auditLog);
        const demoLink = (state.portalLinks || []).find((l) => l.demoToken);
        return sendJson(res, 200, {
          workspace: {
            id: state.workspace.id,
            name: state.workspace.name,
            domain: state.workspace.domain,
            securityLeadEmail: state.workspace.securityLeadEmail,
            dormantDaysThreshold: state.workspace.dormantDaysThreshold,
            standingAdminMaxDays: state.workspace.standingAdminMaxDays
          },
          actor: auth,
          posture,
          auditStatus,
          activeSigningKid: state.activeSigningKid,
          activeVaultKid: state.activeVaultKid,
          orphanedPreview: orphaned.slice(0, 5),
          dormantPreview: dormant.slice(0, 5),
          mfaGapsCount: mfaGaps.length,
          sodViolations: sodViolations.slice(0, 10),
          demoPortal: demoLink
            ? {
                url: `/portal?token=${encodeURIComponent(demoLink.demoToken)}`,
                reviewerEmail: demoLink.reviewerEmail,
                demoPin: '2026'
              }
            : null,
          recentAudit: (state.auditLog || []).slice(-12).reverse()
        });
      }

      // Identities (HRIS Directory)
      if (method === 'GET' && pathname === '/api/identities') {
        requireRole(auth, ['admin', 'security_lead', 'reviewer', 'it_operator', 'observer']);
        return sendJson(res, 200, { identities: state.identities || [] });
      }

      if (method === 'POST' && pathname === '/api/identities') {
        requireRole(auth, ['admin', 'security_lead', 'it_operator']);
        const body = await readJsonBody(req);
        const email = String(body.email || '').trim().toLowerCase();
        const name = String(body.name || '').trim();
        if (!email || !name) {
          return sendJson(res, 400, { code: 'INVALID_IDENTITY', error: 'Identity name and email are required' });
        }
        const existing = findIdentity(state, email);
        if (existing) {
          return sendJson(res, 409, { code: 'IDENTITY_EXISTS', error: `Identity ${email} already exists` });
        }
        const user = {
          id: body.id || randomId('usr'),
          name,
          email,
          title: String(body.title || 'Staff Member').trim(),
          department: String(body.department || 'General').trim(),
          managerEmail: body.managerEmail ? String(body.managerEmail).trim().toLowerCase() : null,
          status: ['active', 'leave', 'terminated', 'contractor_expired'].includes(body.status) ? body.status : 'active',
          hiredAt: body.hiredAt || new Date().toISOString(),
          terminatedAt: body.status === 'terminated' ? (body.terminatedAt || new Date().toISOString()) : null
        };
        state.identities.push(user);
        appendAudit(state, 'identity.created', auth.actorEmail, 'identity', user.id, { email: user.email, status: user.status });
        save();
        return sendJson(res, 201, { identity: user });
      }

      const idStatusMatch = pathname.match(/^\/api\/identities\/([^/]+)\/status$/);
      if (method === 'PATCH' && idStatusMatch) {
        requireRole(auth, ['admin', 'security_lead', 'it_operator']);
        const body = await readJsonBody(req);
        const user = findIdentity(state, decodeURIComponent(idStatusMatch[1]));
        if (!user) return sendJson(res, 404, { code: 'IDENTITY_NOT_FOUND', error: 'Identity not found' });
        const nextStatus = String(body.status || '').trim();
        if (!['active', 'leave', 'terminated', 'contractor_expired'].includes(nextStatus)) {
          return sendJson(res, 400, { code: 'INVALID_STATUS', error: 'Invalid HR status' });
        }
        user.status = nextStatus;
        if (nextStatus === 'terminated' || nextStatus === 'contractor_expired') {
          user.terminatedAt = body.terminatedAt || new Date().toISOString();
        }
        appendAudit(state, 'identity.status_updated', auth.actorEmail, 'identity', user.id, {
          email: user.email,
          status: user.status
        });
        save();
        await emitDomainEvent('identity.status_updated', { identityId: user.id, email: user.email, status: user.status });
        return sendJson(res, 200, { identity: user });
      }

      // Applications Catalog
      if (method === 'GET' && pathname === '/api/applications') {
        requireRole(auth, ['admin', 'security_lead', 'reviewer', 'it_operator', 'observer']);
        return sendJson(res, 200, { applications: state.applications || [] });
      }

      if (method === 'POST' && pathname === '/api/applications') {
        requireRole(auth, ['admin', 'security_lead', 'it_operator']);
        const body = await readJsonBody(req);
        const name = String(body.name || '').trim();
        if (!name) return sendJson(res, 400, { code: 'INVALID_APP', error: 'Application name is required' });
        const app = {
          id: body.id || randomId('app'),
          slug: String(body.slug || name.toLowerCase().replace(/[^a-z0-9]+/g, '-')).replace(/^-|-$/g, ''),
          name,
          category: String(body.category || 'SaaS').trim(),
          criticality: ['tier1_critical', 'tier2_important', 'tier3_standard'].includes(body.criticality)
            ? body.criticality
            : 'tier2_important',
          ownerEmail: String(body.ownerEmail || state.workspace.securityLeadEmail).trim().toLowerCase(),
          requireDualControl: Boolean(body.requireDualControl ?? body.criticality === 'tier1_critical'),
          maxJitTtlMinutes: Math.max(15, Math.min(720, Number(body.maxJitTtlMinutes) || 240)),
          ssoEnforced: body.ssoEnforced !== false
        };
        state.applications.push(app);
        appendAudit(state, 'application.created', auth.actorEmail, 'application', app.id, { name: app.name, criticality: app.criticality });
        save();
        return sendJson(res, 201, { application: app });
      }

      // Entitlements & SoD
      if (method === 'GET' && pathname === '/api/entitlements') {
        requireRole(auth, ['admin', 'security_lead', 'reviewer', 'it_operator', 'observer']);
        const filter = String(urlObj.searchParams.get('filter') || 'all').toLowerCase();
        const sodAll = scanAllSodViolations(state);
        let list = (state.entitlements || []).map((ent) => {
          const user = findIdentity(state, ent.identityId);
          const app = findApplication(state, ent.appId);
          const analysis = scoreEntitlement(ent, state);
          const sod = sodAll.filter((v) => v.entitlementA.id === ent.id || v.entitlementB.id === ent.id);
          return {
            ...ent,
            userName: user ? user.name : ent.userEmail || 'Unknown',
            userEmail: user ? user.email : ent.userEmail || '',
            department: user ? user.department : 'Unknown',
            appName: app ? app.name : ent.appId,
            analysis,
            sodConflicts: sod
          };
        });
        if (filter === 'active') list = list.filter((e) => e.status === 'active');
        else if (filter === 'orphaned') list = list.filter((e) => e.status === 'active' && e.analysis.orphaned);
        else if (filter === 'dormant') list = list.filter((e) => e.status === 'active' && e.analysis.dormant);
        else if (filter === 'sod') list = list.filter((e) => e.status === 'active' && e.sodConflicts.length > 0);
        else if (filter === 'jit') list = list.filter((e) => e.isJit);
        return sendJson(res, 200, { entitlements: list });
      }

      if (method === 'POST' && pathname === '/api/entitlements') {
        requireRole(auth, ['admin', 'security_lead', 'it_operator']);
        const body = await readJsonBody(req);
        const identity = findIdentity(state, body.identityId || body.userEmail);
        const app = findApplication(state, body.appId);
        if (!app) return sendJson(res, 404, { code: 'APP_NOT_FOUND', error: 'Application not found' });
        const role = String(body.role || '').trim();
        if (!role) return sendJson(res, 400, { code: 'ROLE_REQUIRED', error: 'Entitlement role is required' });
        const nowIso = new Date().toISOString();
        const ent = {
          id: randomId('ent'),
          identityId: identity ? identity.id : (body.identityId || randomId('ext')),
          userEmail: identity ? identity.email : String(body.userEmail || '').trim().toLowerCase(),
          appId: app.id,
          role,
          privilegeLevel: String(body.privilegeLevel || 'read').trim(),
          status: 'active',
          isJit: Boolean(body.isJit),
          mfaEnabled: body.mfaEnabled !== false,
          grantedAt: body.grantedAt || nowIso,
          lastUsedAt: body.lastUsedAt || nowIso
        };
        state.entitlements.push(ent);
        const analysis = scoreEntitlement(ent, state);
        appendAudit(state, 'entitlement.granted', auth.actorEmail, 'entitlement', ent.id, {
          userEmail: ent.userEmail,
          appId: ent.appId,
          role: ent.role,
          orphaned: analysis.orphaned
        });
        save();
        return sendJson(res, 201, { entitlement: { ...ent, analysis } });
      }

      if (method === 'GET' && pathname === '/api/sod/rules') {
        requireRole(auth, ['admin', 'security_lead', 'reviewer', 'it_operator', 'observer']);
        return sendJson(res, 200, { rules: state.sodRules || [] });
      }

      if (method === 'POST' && pathname === '/api/sod/rules') {
        requireRole(auth, ['admin', 'security_lead']);
        const body = await readJsonBody(req);
        if (!body.code || !body.name || !body.sideA || !body.sideB) {
          return sendJson(res, 400, { code: 'INVALID_SOD_RULE', error: 'code, name, sideA, and sideB are required' });
        }
        const rule = {
          id: randomId('sod'),
          code: String(body.code).trim().toUpperCase(),
          name: String(body.name).trim(),
          severity: ['critical', 'high', 'medium'].includes(body.severity) ? body.severity : 'critical',
          enforcement: ['hard_block', 'warn'].includes(body.enforcement) ? body.enforcement : 'hard_block',
          frameworkRef: String(body.frameworkRef || 'SOC2 CC6.1').trim(),
          enabled: body.enabled !== false,
          sideA: body.sideA,
          sideB: body.sideB,
          rationale: String(body.rationale || '').trim()
        };
        state.sodRules.push(rule);
        appendAudit(state, 'sod.rule_created', auth.actorEmail, 'sod_rule', rule.id, { code: rule.code, name: rule.name });
        save();
        return sendJson(res, 201, { rule });
      }

      if (method === 'GET' && pathname === '/api/sod/violations') {
        requireRole(auth, ['admin', 'security_lead', 'reviewer', 'it_operator', 'observer']);
        const violations = scanAllSodViolations(state);
        return sendJson(res, 200, { count: violations.length, violations });
      }

      // UAR Campaigns
      if (method === 'GET' && pathname === '/api/campaigns') {
        requireRole(auth, ['admin', 'security_lead', 'reviewer', 'it_operator', 'observer']);
        const campaigns = (state.campaigns || []).map((c) => ({
          ...c,
          summary: summarizeCampaign(c, state)
        }));
        return sendJson(res, 200, { campaigns });
      }

      if (method === 'POST' && pathname === '/api/campaigns') {
        requireRole(auth, ['admin', 'security_lead']);
        const body = await readJsonBody(req);
        const campaign = createUarCampaign(state, body, auth.actorEmail);
        save();
        await emitDomainEvent('uar.campaign_created', {
          campaignId: campaign.id,
          name: campaign.name,
          itemCount: campaign.items.length
        });
        return sendJson(res, 201, { campaign: { ...campaign, summary: summarizeCampaign(campaign, state) } });
      }

      const campDetailMatch = pathname.match(/^\/api\/campaigns\/([^/]+)$/);
      if (method === 'GET' && campDetailMatch) {
        requireRole(auth, ['admin', 'security_lead', 'reviewer', 'it_operator', 'observer']);
        const camp = (state.campaigns || []).find((c) => c.id === decodeURIComponent(campDetailMatch[1]));
        if (!camp) return sendJson(res, 404, { code: 'CAMPAIGN_NOT_FOUND', error: 'Campaign not found' });
        return sendJson(res, 200, { campaign: { ...camp, summary: summarizeCampaign(camp, state) } });
      }

      const campItemDecideMatch = pathname.match(/^\/api\/campaigns\/([^/]+)\/items\/([^/]+)\/decide$/);
      if (method === 'POST' && campItemDecideMatch) {
        requireRole(auth, ['admin', 'security_lead', 'reviewer']);
        const body = await readJsonBody(req);
        const actorEmail = body.reviewerEmail || auth.actorEmail;
        const result = decideReviewItem(
          state,
          decodeURIComponent(campItemDecideMatch[1]),
          decodeURIComponent(campItemDecideMatch[2]),
          body,
          actorEmail,
          actorEmail
        );
        save();
        await emitDomainEvent('uar.item_decided', {
          campaignId: decodeURIComponent(campItemDecideMatch[1]),
          itemId: result.item.id,
          decision: result.item.decision,
          rubberStampFlagged: result.item.rubberStampFlagged
        });
        return sendJson(res, 200, result);
      }

      const campCertifyMatch = pathname.match(/^\/api\/campaigns\/([^/]+)\/certify$/);
      if (method === 'POST' && campCertifyMatch) {
        requireRole(auth, ['admin', 'security_lead']);
        const body = await readJsonBody(req);
        const result = certifyCampaign(state, decodeURIComponent(campCertifyMatch[1]), body, auth.actorEmail);
        save();
        await emitDomainEvent('uar.campaign_certified', {
          campaignId: result.campaign.id,
          name: result.campaign.name,
          fingerprint: result.certificate.fingerprint
        });
        return sendJson(res, 200, result);
      }

      const campPortalMatch = pathname.match(/^\/api\/campaigns\/([^/]+)\/portal-links$/);
      if (method === 'POST' && campPortalMatch) {
        requireRole(auth, ['admin', 'security_lead']);
        const body = await readJsonBody(req);
        const camp = (state.campaigns || []).find((c) => c.id === decodeURIComponent(campPortalMatch[1]));
        if (!camp) return sendJson(res, 404, { code: 'CAMPAIGN_NOT_FOUND', error: 'Campaign not found' });
        const reviewerEmail = String(body.reviewerEmail || '').trim().toLowerCase();
        if (!reviewerEmail) {
          return sendJson(res, 400, { code: 'REVIEWER_REQUIRED', error: 'reviewerEmail is required' });
        }
        const reviewerUser = findIdentity(state, reviewerEmail);
        const pin = body.pin ? String(body.pin).trim() : null;
        const ttlSeconds = Math.max(300, Math.min(86400 * 30, Number(body.ttlSeconds) || 86400 * 14));
        const signed = signToken(
          {
            campaignId: camp.id,
            reviewerEmail,
            reviewerName: reviewerUser ? reviewerUser.name : reviewerEmail
          },
          state.portalSecret,
          ttlSeconds,
          'AFMC1'
        );
        const record = {
          id: randomId('plk'),
          jti: signed.payload.jti,
          campaignId: camp.id,
          reviewerEmail,
          reviewerName: reviewerUser ? reviewerUser.name : reviewerEmail,
          pinHash: pin ? hashPin(pin) : null,
          pinRequired: Boolean(pin),
          issuedAt: new Date().toISOString(),
          expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
          issuedBy: auth.actorEmail
        };
        state.portalLinks.push(record);
        appendAudit(state, 'portal.link_issued', auth.actorEmail, 'portal_link', record.jti, {
          campaignId: camp.id,
          reviewerEmail,
          pinRequired: record.pinRequired
        });
        save();
        return sendJson(res, 201, {
          link: {
            id: record.id,
            jti: record.jti,
            campaignId: record.campaignId,
            reviewerEmail: record.reviewerEmail,
            pinRequired: record.pinRequired,
            expiresAt: record.expiresAt,
            token: signed.token,
            portalUrl: `/portal?token=${encodeURIComponent(signed.token)}`
          }
        });
      }

      if (method === 'GET' && pathname === '/api/portal-links') {
        requireRole(auth, ['admin', 'security_lead']);
        const links = (state.portalLinks || []).map((l) => ({
          id: l.id,
          jti: l.jti,
          campaignId: l.campaignId,
          reviewerEmail: l.reviewerEmail,
          reviewerName: l.reviewerName,
          pinRequired: l.pinRequired,
          issuedAt: l.issuedAt,
          expiresAt: l.expiresAt,
          revoked: (state.revokedPortalJtis || []).includes(l.jti)
        }));
        return sendJson(res, 200, { portalLinks: links });
      }

      const revokePortalMatch = pathname.match(/^\/api\/portal-links\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokePortalMatch) {
        requireRole(auth, ['admin', 'security_lead']);
        const jti = decodeURIComponent(revokePortalMatch[1]);
        if (!state.revokedPortalJtis.includes(jti)) {
          state.revokedPortalJtis.push(jti);
        }
        appendAudit(state, 'portal.link_revoked', auth.actorEmail, 'portal_link', jti, {});
        save();
        return sendJson(res, 200, { revoked: true, jti });
      }

      // Revocation SLA Tickets
      if (method === 'GET' && pathname === '/api/revocations') {
        requireRole(auth, ['admin', 'security_lead', 'reviewer', 'it_operator', 'observer']);
        return sendJson(res, 200, { revocations: state.revocations || [] });
      }

      const execRevMatch = pathname.match(/^\/api\/revocations\/([^/]+)\/execute$/);
      if (method === 'POST' && execRevMatch) {
        requireRole(auth, ['admin', 'security_lead', 'it_operator']);
        const body = await readJsonBody(req);
        const result = executeRevocationTicket(state, decodeURIComponent(execRevMatch[1]), body, auth.actorEmail);
        save();
        await emitDomainEvent('revocation.completed', {
          ticketId: result.ticket.id,
          userEmail: result.ticket.userEmail,
          appName: result.ticket.appName,
          action: result.ticket.action
        });
        return sendJson(res, 200, result);
      }

      // JIT Privileged Access Elevation
      if (method === 'GET' && pathname === '/api/jit') {
        requireRole(auth, ['admin', 'security_lead', 'reviewer', 'it_operator', 'observer']);
        const expired = reapExpiredJitGrants(state);
        if (expired.length > 0) save();
        return sendJson(res, 200, { grants: state.jitGrants || [] });
      }

      if (method === 'POST' && pathname === '/api/jit') {
        requireRole(auth, ['admin', 'security_lead', 'reviewer', 'it_operator']);
        const body = await readJsonBody(req);
        const grant = requestJitElevation(state, body, auth.actorEmail, auth.role);
        save();
        await emitDomainEvent('jit.requested', {
          grantId: grant.id,
          requesterEmail: grant.requesterEmail,
          appName: grant.appName,
          role: grant.role,
          ttlMinutes: grant.ttlMinutes
        });
        return sendJson(res, 201, { grant });
      }

      if (method === 'POST' && pathname === '/api/jit/reap') {
        requireRole(auth, ['admin', 'security_lead', 'it_operator']);
        const body = await readJsonBody(req);
        const expired = reapExpiredJitGrants(state, body.nowIso || null);
        save();
        for (const g of expired) {
          await emitDomainEvent('jit.expired', {
            grantId: g.id,
            requesterEmail: g.requesterEmail,
            appName: g.appName,
            role: g.role
          });
        }
        return sendJson(res, 200, { reapedCount: expired.length, expiredGrants: expired });
      }

      const jitDecideMatch = pathname.match(/^\/api\/jit\/([^/]+)\/decide$/);
      if (method === 'POST' && jitDecideMatch) {
        requireRole(auth, ['admin', 'security_lead', 'reviewer']);
        const body = await readJsonBody(req);
        const result = decideJitGrant(state, decodeURIComponent(jitDecideMatch[1]), body, auth.actorEmail, auth.name);
        save();
        await emitDomainEvent(result.activated ? 'jit.activated' : 'jit.decided', {
          grantId: result.grant.id,
          status: result.grant.status,
          requesterEmail: result.grant.requesterEmail,
          appName: result.grant.appName
        });
        return sendJson(res, 200, result);
      }

      const jitRevokeMatch = pathname.match(/^\/api\/jit\/([^/]+)\/revoke$/);
      if (method === 'POST' && jitRevokeMatch) {
        requireRole(auth, ['admin', 'security_lead', 'it_operator']);
        const body = await readJsonBody(req);
        const result = revokeJitGrant(state, decodeURIComponent(jitRevokeMatch[1]), body, auth.actorEmail);
        save();
        await emitDomainEvent('jit.revoked', {
          grantId: result.grant.id,
          requesterEmail: result.grant.requesterEmail,
          appName: result.grant.appName
        });
        return sendJson(res, 200, result);
      }

      // Governance Sweep
      if (method === 'POST' && pathname === '/api/sweep') {
        requireRole(auth, ['admin', 'security_lead', 'it_operator']);
        const body = await readJsonBody(req);
        const summary = runGovernanceSweep(state, body.nowIso || null);
        save();
        if (summary.alertsEmitted > 0) {
          await emitDomainEvent('sweep.completed', {
            sweptAt: summary.sweptAt,
            expiredJit: summary.expiredJit.length,
            overdueCampaigns: summary.overdueCampaigns.length,
            overdueRevocations: summary.overdueRevocations.length,
            newOrphanAlerts: summary.newOrphanAlerts.length,
            newDormantAlerts: summary.newDormantAlerts.length
          });
        }
        return sendJson(res, 200, summary);
      }

      // AES-256-GCM Encrypted Evidence Vault
      if (method === 'GET' && pathname === '/api/evidence') {
        requireRole(auth, ['admin', 'security_lead', 'reviewer', 'it_operator', 'observer']);
        const artifacts = (state.evidenceArtifacts || []).map((a) => ({
          id: a.id,
          title: a.title,
          category: a.category,
          campaignId: a.campaignId,
          sha256: a.sha256,
          sizeBytes: a.sizeBytes,
          vaultKid: a.envelope ? a.envelope.kid : null,
          alg: a.envelope ? a.envelope.alg : null,
          uploadedAt: a.uploadedAt,
          uploadedBy: a.uploadedBy
        }));
        return sendJson(res, 200, { artifacts, activeVaultKid: state.activeVaultKid });
      }

      if (method === 'POST' && pathname === '/api/evidence') {
        requireRole(auth, ['admin', 'security_lead', 'it_operator']);
        const body = await readJsonBody(req);
        const title = String(body.title || '').trim();
        const content = String(body.content || '');
        if (!title || !content) {
          return sendJson(res, 400, { code: 'INVALID_EVIDENCE', error: 'Evidence title and content are required' });
        }
        const category = String(body.category || 'idp_snapshot').trim();
        const id = randomId('evd');
        const aadContext = `accessforge:evidence:${id}:${category}`;
        const activeKey = (state.vaultKeys || []).find((k) => k.kid === state.activeVaultKid) || state.vaultKeys[0];
        const envelope = encryptVaultBlob(content, activeKey, aadContext);
        const artifact = {
          id,
          title,
          category,
          campaignId: body.campaignId || null,
          sha256: sha256Hex(content),
          sizeBytes: Buffer.byteLength(content, 'utf8'),
          envelope,
          aadContext,
          uploadedAt: new Date().toISOString(),
          uploadedBy: auth.actorEmail
        };
        state.evidenceArtifacts.push(artifact);
        appendAudit(state, 'evidence.encrypted', auth.actorEmail, 'evidence', id, {
          title,
          category,
          vaultKid: activeKey.kid,
          sha256: artifact.sha256
        });
        save();
        return sendJson(res, 201, {
          artifact: {
            id: artifact.id,
            title: artifact.title,
            category: artifact.category,
            campaignId: artifact.campaignId,
            sha256: artifact.sha256,
            sizeBytes: artifact.sizeBytes,
            vaultKid: activeKey.kid,
            uploadedAt: artifact.uploadedAt
          }
        });
      }

      const decryptMatch = pathname.match(/^\/api\/evidence\/([^/]+)\/decrypt$/);
      if (method === 'GET' && decryptMatch) {
        requireRole(auth, ['admin', 'security_lead']);
        const artifact = (state.evidenceArtifacts || []).find((a) => a.id === decodeURIComponent(decryptMatch[1]));
        if (!artifact) return sendJson(res, 404, { code: 'EVIDENCE_NOT_FOUND', error: 'Evidence artifact not found' });
        const plaintext = decryptVaultBlob(artifact.envelope, state.vaultKeys, artifact.aadContext);
        appendAudit(state, 'evidence.decrypted', auth.actorEmail, 'evidence', artifact.id, { title: artifact.title });
        save();
        return sendJson(res, 200, {
          id: artifact.id,
          title: artifact.title,
          category: artifact.category,
          sha256: artifact.sha256,
          vaultKid: artifact.envelope.kid,
          content: plaintext
        });
      }

      // Cryptographic Key Rotation & Verification
      if (method === 'POST' && pathname === '/api/crypto/rotate-signing-key') {
        requireRole(auth, ['admin']);
        const nextKey = generateEd25519Keypair(randomId('afk'));
        state.signingKeys.push(nextKey);
        const previousKid = state.activeSigningKid;
        state.activeSigningKid = nextKey.kid;
        appendAudit(state, 'crypto.signing_key_rotated', auth.actorEmail, 'signing_key', nextKey.kid, {
          previousKid,
          totalActiveJwks: state.signingKeys.length
        });
        save();
        return sendJson(res, 200, {
          previousKid,
          activeSigningKid: nextKey.kid,
          jwks: publicJwksPayload()
        });
      }

      if (method === 'POST' && pathname === '/api/crypto/rotate-vault-key') {
        requireRole(auth, ['admin']);
        const nextKey = generateVaultKey(randomId('afv'));
        state.vaultKeys.push(nextKey);
        const previousKid = state.activeVaultKid;
        let rewrappedCount = 0;
        for (const art of (state.evidenceArtifacts || [])) {
          const plain = decryptVaultBlob(art.envelope, state.vaultKeys, art.aadContext);
          art.envelope = encryptVaultBlob(plain, nextKey, art.aadContext);
          rewrappedCount += 1;
        }
        state.activeVaultKid = nextKey.kid;
        appendAudit(state, 'crypto.vault_key_rotated', auth.actorEmail, 'vault_key', nextKey.kid, {
          previousKid,
          rewrappedCount
        });
        save();
        return sendJson(res, 200, {
          previousKid,
          activeVaultKid: nextKey.kid,
          rewrappedCount
        });
      }

      if (method === 'POST' && pathname === '/api/crypto/verify-certificate') {
        requireRole(auth, ['admin', 'security_lead', 'reviewer', 'it_operator', 'observer']);
        const body = await readJsonBody(req);
        const resVerify = verifyEd25519Certificate(body.certificate, state.signingKeys, body.expectedTyp || null);
        return sendJson(res, 200, resVerify);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireRole(auth, ['admin', 'security_lead']);
        const webhooks = (state.webhooks || []).map((w) => ({
          id: w.id,
          name: w.name,
          url: w.url,
          format: w.format,
          events: w.events,
          enabled: w.enabled,
          secretPreview: `${String(w.secret || '').slice(0, 8)}...`,
          hasGracePreviousSecret: Boolean(w.previousSecret && w.previousSecretExpiresAt && Date.parse(w.previousSecretExpiresAt) > Date.now()),
          createdAt: w.createdAt
        }));
        return sendJson(res, 200, {
          webhooks,
          deliveries: (state.webhookDeliveries || []).slice(-30).reverse()
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requireRole(auth, ['admin', 'security_lead']);
        const body = await readJsonBody(req);
        let safeUrl;
        try {
          safeUrl = assertSafeWebhookUrl(body.url, { allowLoopback: Boolean(state.workspace?.allowLoopbackWebhooks) });
        } catch (err) {
          return sendJson(res, 400, { code: 'SSRF_BLOCKED', error: err.message });
        }
        const secret = body.secret ? String(body.secret) : `whsec_${randomId('af')}`;
        const webhook = {
          id: randomId('wh'),
          name: String(body.name || 'Security Webhook').trim(),
          url: safeUrl,
          format: ['json', 'slack', 'discord'].includes(body.format) ? body.format : 'json',
          events: Array.isArray(body.events) && body.events.length > 0 ? body.events : ['*'],
          secret,
          previousSecret: null,
          previousSecretExpiresAt: null,
          enabled: body.enabled !== false,
          createdAt: new Date().toISOString()
        };
        state.webhooks.push(webhook);
        appendAudit(state, 'webhook.created', auth.actorEmail, 'webhook', webhook.id, { url: webhook.url, format: webhook.format });
        save();
        return sendJson(res, 201, { webhook });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        requireRole(auth, ['admin', 'security_lead']);
        const wh = (state.webhooks || []).find((w) => w.id === decodeURIComponent(whRotateMatch[1]));
        if (!wh) return sendJson(res, 404, { code: 'WEBHOOK_NOT_FOUND', error: 'Webhook not found' });
        const body = await readJsonBody(req);
        const graceHours = Math.max(1, Math.min(168, Number(body.graceHours) || 24));
        wh.previousSecret = wh.secret;
        wh.previousSecretExpiresAt = new Date(Date.now() + graceHours * 3600000).toISOString();
        wh.secret = body.newSecret ? String(body.newSecret) : `whsec_${randomId('af')}`;
        appendAudit(state, 'webhook.secret_rotated', auth.actorEmail, 'webhook', wh.id, {
          graceUntil: wh.previousSecretExpiresAt
        });
        save();
        return sendJson(res, 200, {
          id: wh.id,
          secret: wh.secret,
          previousSecretExpiresAt: wh.previousSecretExpiresAt
        });
      }

      const whTestMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/test$/);
      if (method === 'POST' && whTestMatch) {
        requireRole(auth, ['admin', 'security_lead']);
        const wh = (state.webhooks || []).find((w) => w.id === decodeURIComponent(whTestMatch[1]));
        if (!wh) return sendJson(res, 404, { code: 'WEBHOOK_NOT_FOUND', error: 'Webhook not found' });
        const delivery = await deliverSingleWebhook(
          state,
          wh,
          'accessforge.ping',
          { workspace: state.workspace.name, testedBy: auth.actorEmail },
          { allowLoopback: Boolean(state.workspace?.allowLoopbackWebhooks) }
        );
        save();
        return sendJson(res, 200, { delivery });
      }

      const whDelMatch = pathname.match(/^\/api\/webhooks\/([^/]+)$/);
      if (method === 'DELETE' && whDelMatch) {
        requireRole(auth, ['admin']);
        const id = decodeURIComponent(whDelMatch[1]);
        const idx = (state.webhooks || []).findIndex((w) => w.id === id);
        if (idx === -1) return sendJson(res, 404, { code: 'WEBHOOK_NOT_FOUND', error: 'Webhook not found' });
        state.webhooks.splice(idx, 1);
        appendAudit(state, 'webhook.deleted', auth.actorEmail, 'webhook', id, {});
        save();
        return sendJson(res, 200, { deleted: true, id });
      }

      // Scoped RBAC API Keys
      if (method === 'GET' && pathname === '/api/keys') {
        requireRole(auth, ['admin']);
        const keys = (state.apiKeys || []).map((k) => ({
          id: k.id,
          name: k.name,
          role: k.role,
          prefix: k.prefix,
          actorEmail: k.actorEmail,
          enabled: k.enabled !== false,
          createdAt: k.createdAt
        }));
        return sendJson(res, 200, { keys });
      }

      if (method === 'POST' && pathname === '/api/keys') {
        requireRole(auth, ['admin']);
        const body = await readJsonBody(req);
        const role = ['admin', 'security_lead', 'reviewer', 'it_operator', 'observer'].includes(body.role)
          ? body.role
          : 'reviewer';
        const generated = generateApiKey(role);
        const record = {
          id: randomId('key'),
          name: String(body.name || `${role} key`).trim(),
          role: generated.role,
          prefix: generated.prefix,
          hash: generated.hash,
          actorEmail: String(body.actorEmail || `${role}@${state.workspace.domain}`).trim().toLowerCase(),
          enabled: true,
          createdAt: new Date().toISOString()
        };
        state.apiKeys.push(record);
        appendAudit(state, 'apikey.created', auth.actorEmail, 'api_key', record.id, { role: record.role, prefix: record.prefix });
        save();
        return sendJson(res, 201, {
          key: {
            id: record.id,
            name: record.name,
            role: record.role,
            prefix: record.prefix,
            actorEmail: record.actorEmail,
            rawKey: generated.raw
          }
        });
      }

      const keyRevokeMatch = pathname.match(/^\/api\/keys\/([^/]+)\/revoke$/);
      if (method === 'POST' && keyRevokeMatch) {
        requireRole(auth, ['admin']);
        const key = (state.apiKeys || []).find((k) => k.id === decodeURIComponent(keyRevokeMatch[1]));
        if (!key) return sendJson(res, 404, { code: 'KEY_NOT_FOUND', error: 'API key not found' });
        key.enabled = false;
        appendAudit(state, 'apikey.revoked', auth.actorEmail, 'api_key', key.id, { role: key.role });
        save();
        return sendJson(res, 200, { revoked: true, id: key.id });
      }

      // Audit Chain & Exports
      if (method === 'GET' && pathname === '/api/audit') {
        requireRole(auth, ['admin', 'security_lead', 'reviewer', 'it_operator', 'observer']);
        const verification = verifyAuditChain(state.auditLog);
        return sendJson(res, 200, {
          verification,
          entries: (state.auditLog || []).slice(-100).reverse()
        });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        requireRole(auth, ['admin', 'security_lead', 'reviewer', 'it_operator', 'observer']);
        return sendJson(res, 200, verifyAuditChain(state.auditLog));
      }

      if (method === 'GET' && pathname === '/api/exports/entitlements.csv') {
        requireRole(auth, ['admin', 'security_lead', 'it_operator', 'observer']);
        return sendText(res, 200, 'text/csv; charset=utf-8', exportEntitlementsCsv(state), {
          'Content-Disposition': 'attachment; filename="accessforge-entitlements.csv"'
        });
      }

      const campCsvMatch = pathname.match(/^\/api\/exports\/campaigns\/([^/]+)\/items\.csv$/);
      if (method === 'GET' && campCsvMatch) {
        requireRole(auth, ['admin', 'security_lead', 'reviewer', 'observer']);
        const camp = (state.campaigns || []).find((c) => c.id === decodeURIComponent(campCsvMatch[1]));
        if (!camp) return sendJson(res, 404, { code: 'CAMPAIGN_NOT_FOUND', error: 'Campaign not found' });
        return sendText(res, 200, 'text/csv; charset=utf-8', exportCampaignItemsCsv(camp), {
          'Content-Disposition': `attachment; filename="accessforge-${camp.id}-items.csv"`
        });
      }

      if (method === 'GET' && pathname === '/api/exports/jit.csv') {
        requireRole(auth, ['admin', 'security_lead', 'it_operator', 'observer']);
        return sendText(res, 200, 'text/csv; charset=utf-8', exportJitGrantsCsv(state), {
          'Content-Disposition': 'attachment; filename="accessforge-jit-grants.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/revocations.csv') {
        requireRole(auth, ['admin', 'security_lead', 'it_operator', 'observer']);
        return sendText(res, 200, 'text/csv; charset=utf-8', exportRevocationsCsv(state), {
          'Content-Disposition': 'attachment; filename="accessforge-revocations.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/soc2-evidence-pack.html') {
        requireRole(auth, ['admin', 'security_lead', 'observer']);
        return sendText(res, 200, 'text/html; charset=utf-8', renderSoc2EvidencePackHtml(state));
      }

      if (method === 'GET' && pathname === '/api/exports/forensic-bundle.json') {
        requireRole(auth, ['admin', 'security_lead', 'observer']);
        return sendJson(res, 200, buildForensicBundle(state));
      }

      return sendJson(res, 404, { code: 'NOT_FOUND', error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      const status = Number(err.statusCode) || 500;
      const body = {
        code: err.code || (status === 500 ? 'INTERNAL_ERROR' : 'REQUEST_ERROR'),
        error: err.message || 'Internal server error'
      };
      if (err.details) body.details = err.details;
      return sendJson(res, status, body);
    }
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      if (!res.headersSent) {
        sendJson(res, 500, { code: 'INTERNAL_ERROR', error: err.message });
      }
    });
  });

  function close() {
    sseHub.closeAll();
    return new Promise((resolve) => server.close(() => resolve()));
  }

  return {
    server,
    state,
    store,
    sseHub,
    save,
    close,
    demoAdminKey: DEMO_ADMIN_KEY
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT) || 3434;
  const host = process.env.HOST || '127.0.0.1';
  const app = createApp({
    dataFile: process.env.ACCESSFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'accessforge-state.json'),
    allowLoopbackWebhooks: process.env.ACCESSFORGE_ALLOW_LOOPBACK_WEBHOOKS === 'true'
  });
  app.server.listen(port, host, () => {
    console.log(`AccessForge SOC2 CC6.2 UAR & JIT Studio running at http://${host}:${port}`);
    console.log(`Demo Admin API Key: ${app.demoAdminKey}`);
  });
}

module.exports = { createApp, DEMO_ADMIN_KEY };
