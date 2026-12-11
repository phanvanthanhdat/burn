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
const { evaluateTransferRisk, evaluateRetentionStatus, addDaysIso } = require('./privacy-engine');
const {
  httpError,
  createRopaActivity,
  updateRopaActivity,
  evaluateActivityLaunchGate,
  createDpia,
  updateDpia,
  decideDpia,
  createTransfer,
  approveTransfer,
  createRetentionSchedule,
  createLegalHold,
  releaseLegalHold,
  executeRetentionPurge,
  certifyRetentionPurge,
  storeEvidenceItem,
  decryptEvidenceItem,
  sanitizeActivityForPortal
} = require('./ropa-engine');
const { evaluateOrgPrivacyPosture, runGovernanceSweep, issueRopaReadinessCertificate } = require('./compliance-engine');
const { exportCsv, exportRegulatorPackHtml, exportPrometheusMetrics, exportForensicBundle } = require('./exporters');
const { createSeedState } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

const MAX_BODY_BYTES = 2 * 1024 * 1024;

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(httpError(413, 'PAYLOAD_TOO_LARGE', 'Request body exceeds 2MB limit'));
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
        reject(httpError(400, 'INVALID_JSON', 'Request body must be valid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function setSecurityHeaders(res, isHtml = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  if (isHtml) {
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    );
  }
}

function sendJson(res, statusCode, payload) {
  setSecurityHeaders(res, false);
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

function sendText(res, statusCode, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  setSecurityHeaders(res, contentType.includes('text/html'));
  res.writeHead(statusCode, { 'Content-Type': contentType, ...extraHeaders });
  res.end(text);
}

function maskEmail(email) {
  const s = String(email || '');
  const parts = s.split('@');
  if (parts.length !== 2) return '***';
  const local = parts[0];
  return `${local.slice(0, 2)}***@${parts[1]}`;
}

function authenticateApiKey(req, state, urlObj) {
  const headerKey = req.headers['x-api-key']
    || (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
      ? req.headers.authorization.slice(7).trim()
      : '')
    || urlObj.searchParams.get('apiKey')
    || '';
  if (!headerKey) return null;
  const hashed = sha256Hex(headerKey);
  const found = (state.apiKeys || []).find((k) => k.active && k.hash === hashed);
  if (!found) return null;
  return {
    keyId: found.id,
    label: found.label,
    role: found.role,
    actor: `${found.role}:${found.label}`
  };
}

function requireAuth(auth, allowedRoles = null) {
  if (!auth) throw httpError(401, 'UNAUTHORIZED', 'Valid X-API-Key or Bearer token required');
  if (allowedRoles && !allowedRoles.includes(auth.role)) {
    throw httpError(403, 'FORBIDDEN', `Role "${auth.role}" lacks permission for this endpoint`);
  }
}

function authenticatePortal(req, state, urlObj, providedPin = null) {
  const token = req.headers['x-portal-token']
    || urlObj.searchParams.get('token')
    || '';
  const verified = verifyToken(token, state.portalSecret, state.revokedJtis || [], 'PFOP1');
  if (!verified.valid) {
    throw httpError(401, verified.code || 'PORTAL_UNAUTHORIZED', verified.error || 'Invalid portal token');
  }
  const link = (state.portalLinks || []).find((l) => l.jti === verified.payload.jti);
  if (!link || link.revoked) {
    throw httpError(401, 'TOKEN_REVOKED', 'Portal link has been revoked');
  }
  if (link.pinHash) {
    const pin = providedPin !== null ? providedPin : (req.headers['x-portal-pin'] || urlObj.searchParams.get('pin') || '');
    if (!verifyPin(pin, link.pinHash)) {
      throw httpError(403, 'INVALID_PORTAL_PIN', 'Valid portal access PIN is required');
    }
  }
  return { link, payload: verified.payload };
}

function buildPublicJwks(state) {
  return {
    keys: (state.signingKeys || []).map((k) => ({
      kid: k.kid,
      kty: k.kty,
      crv: k.crv,
      alg: k.alg,
      use: k.use,
      x: k.x,
      createdAt: k.createdAt
    }))
  };
}

function createPrivacyForgeApp(options = {}) {
  const dataFile = options.dataFile === undefined
    ? path.join(__dirname, '..', 'data', 'privacyforge-state.json')
    : options.dataFile;
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks || process.env.PRIVACYFORGE_ALLOW_LOOPBACK_WEBHOOKS === '1');
  const exposeDemoHints = options.exposeDemoHints !== undefined ? Boolean(options.exposeDemoHints) : true;

  const store = new AtomicJsonStore(dataFile, createSeedState);
  const state = store.load();
  const sseHub = new SseHub();
  const webhookEngine = new WebhookEngine({ allowLoopback: allowLoopbackWebhooks });

  function saveAndBroadcast(eventName, data) {
    store.save();
    if (eventName) sseHub.broadcast(eventName, data);
  }

  function serveStatic(res, relPath) {
    const safeRel = path.normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, '');
    const absPath = path.join(PUBLIC_DIR, safeRel);
    if (!absPath.startsWith(PUBLIC_DIR) || !fs.existsSync(absPath)) {
      sendJson(res, 404, { error: 'NOT_FOUND', message: 'Static asset not found' });
      return;
    }
    const ext = path.extname(absPath).toLowerCase();
    const content = fs.readFileSync(absPath);
    setSecurityHeaders(res, ext === '.html');
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'Cache-Control': 'no-cache'
    });
    res.end(content);
  }

  async function handleRequest(req, res) {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // Static UI pages & assets
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStatic(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStatic(res, 'portal.html');
      }
      if (method === 'GET' && ['/app.js', '/portal.js', '/styles.css', '/widget.js'].includes(pathname)) {
        return serveStatic(res, pathname.slice(1));
      }

      // Health & JWKS & Metrics
      if (method === 'GET' && pathname === '/health') {
        const audit = verifyAuditChain(state.auditLog || []);
        return sendJson(res, 200, {
          status: 'ok',
          product: 'PrivacyForge',
          version: state.version,
          orgSlug: state.org.slug,
          auditChainValid: audit.valid,
          ts: new Date().toISOString()
        });
      }

      if (method === 'GET' && pathname === '/.well-known/privacyforge-keys.json') {
        return sendJson(res, 200, buildPublicJwks(state));
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, exportPrometheusMetrics(state), 'text/plain; version=0.0.4; charset=utf-8');
      }

      // Public Posture Summary & 1-Line Shadow-DOM Widget
      const pubPostureMatch = pathname.match(/^\/api\/public\/posture\/([a-z0-9-]+)$/i);
      if (method === 'GET' && pubPostureMatch) {
        const slug = pubPostureMatch[1].toLowerCase();
        if (slug !== state.org.slug.toLowerCase()) {
          throw httpError(404, 'ORG_NOT_FOUND', 'Organization not found');
        }
        const posture = evaluateOrgPrivacyPosture(state);
        return sendJson(res, 200, {
          orgName: posture.orgName,
          orgSlug: posture.orgSlug,
          dpoName: posture.dpoName,
          privacyScore: posture.privacyScore,
          grade: posture.grade,
          totalRopaActivities: posture.metrics.totalRopaActivities,
          ropaCompletenessPct: posture.metrics.ropaCompletenessPct,
          dpiaCoveragePct: posture.metrics.dpiaCoveragePct,
          transferCompliancePct: posture.metrics.transferCompliancePct,
          retentionSlaPct: posture.metrics.retentionSlaPct,
          certifiedPurgeCount: posture.metrics.certifiedPurgeCount,
          controls: posture.controls,
          auditChainValid: posture.auditChainValid,
          evaluatedAt: posture.evaluatedAt
        });
      }

      const widgetMatch = pathname.match(/^\/widget\/([a-z0-9-]+)\.js$/i);
      if (method === 'GET' && widgetMatch) {
        const slug = widgetMatch[1].toLowerCase();
        if (slug !== state.org.slug.toLowerCase()) {
          throw httpError(404, 'ORG_NOT_FOUND', 'Organization not found');
        }
        const widgetSrc = fs.readFileSync(path.join(PUBLIC_DIR, 'widget.js'), 'utf8');
        const injected = `window.__PRIVACYFORGE_ORG_SLUG__=${JSON.stringify(state.org.slug)};\n${widgetSrc}`;
        return sendText(res, 200, injected, 'application/javascript; charset=utf-8', { 'Cache-Control': 'public, max-age=60' });
      }

      // Public Demo Bootstrap Helper (for Studio initial UX only when enabled)
      if (method === 'GET' && pathname === '/api/bootstrap') {
        if (!exposeDemoHints) {
          return sendJson(res, 200, { org: state.org, demoEnabled: false });
        }
        return sendJson(res, 200, {
          org: state.org,
          demoEnabled: true,
          demoKeys: state.demoKeys
        });
      }

      // Portal Auth & Scoped Portal Endpoints (Zero-Leakage Department Owner Portal)
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const token = body.token || req.headers['x-portal-token'] || '';
        const pin = body.pin || req.headers['x-portal-pin'] || '';
        const fakeUrl = new URL(`http://localhost/api/portal/auth?token=${encodeURIComponent(token)}`);
        const { link } = authenticatePortal(req, state, fakeUrl, pin);
        appendAudit(state, 'portal.authenticated', link.ownerEmail, 'portal_link', link.jti, {
          department: link.department
        });
        store.save();
        return sendJson(res, 200, {
          authenticated: true,
          department: link.department,
          ownerEmail: link.ownerEmail,
          orgName: state.org.name,
          expiresAt: link.expiresAt
        });
      }

      if (method === 'GET' && pathname === '/api/portal/session') {
        const { link } = authenticatePortal(req, state, urlObj);
        const deptActivities = (state.ropaActivities || [])
          .filter((a) => a.department.toLowerCase() === link.department.toLowerCase())
          .map(sanitizeActivityForPortal);
        const deptActivityIds = new Set(deptActivities.map((a) => a.id));
        const deptDpias = (state.dpias || [])
          .filter((d) => deptActivityIds.has(d.activityId))
          .map((d) => ({
            id: d.id,
            activityId: d.activityId,
            activityCode: d.activityCode,
            title: d.title,
            status: d.status,
            inherentScore: d.inherentScore,
            residualScore: d.residualScore,
            residualLevel: d.residualLevel,
            priorConsultationRequired: d.priorConsultationRequired,
            mitigations: d.mitigations,
            dpoComments: d.dpoComments,
            certificateFingerprint: d.certificateFingerprint,
            approvedAt: d.approvedAt
          }));
        const deptSchedules = (state.retentionSchedules || [])
          .filter((s) => deptActivityIds.has(s.activityId))
          .map((s) => ({
            id: s.id,
            activityId: s.activityId,
            activityCode: s.activityCode,
            name: s.name,
            targetSystem: s.targetSystem,
            retentionDays: s.retentionDays,
            deletionMethod: s.deletionMethod,
            liveStatus: evaluateRetentionStatus(s, state.legalHolds || [])
          }));
        const deptPurges = (state.purgeLogs || [])
          .filter((p) => deptActivityIds.has(p.activityId))
          .map((p) => ({
            id: p.id,
            scheduleId: p.scheduleId,
            activityCode: p.activityCode,
            recordsEvaluated: p.recordsEvaluated,
            recordsPurged: p.recordsPurged,
            status: p.status,
            executedAt: p.executedAt,
            certifiedAt: p.certifiedAt,
            certificateFingerprint: p.certificateFingerprint
          }));
        return sendJson(res, 200, {
          orgName: state.org.name,
          dpoName: state.org.dpoName,
          department: link.department,
          ownerEmail: link.ownerEmail,
          activities: deptActivities,
          dpias: deptDpias,
          retentionSchedules: deptSchedules,
          purgeLogs: deptPurges
        });
      }

      const portalDpiaMatch = pathname.match(/^\/api\/portal\/dpias\/([^/]+)\/mitigations$/);
      if (method === 'POST' && portalDpiaMatch) {
        const { link } = authenticatePortal(req, state, urlObj);
        const dpia = (state.dpias || []).find((d) => d.id === portalDpiaMatch[1]);
        if (!dpia || dpia.department.toLowerCase() !== link.department.toLowerCase()) {
          throw httpError(404, 'DPIA_NOT_FOUND', 'DPIA not found in your department scope');
        }
        const body = await readJsonBody(req);
        const updated = updateDpia(state, dpia.id, {
          mitigations: body.mitigations,
          necessityProportionality: body.necessityProportionality,
          submitForReview: body.submitForReview !== false,
          submittedBy: link.ownerEmail
        }, link.ownerEmail);
        saveAndBroadcast('dpia.updated', { dpiaId: updated.id, status: updated.status, residualScore: updated.residualScore });
        return sendJson(res, 200, {
          id: updated.id,
          status: updated.status,
          inherentScore: updated.inherentScore,
          residualScore: updated.residualScore,
          residualLevel: updated.residualLevel,
          mitigations: updated.mitigations
        });
      }

      const portalPurgeMatch = pathname.match(/^\/api\/portal\/schedules\/([^/]+)\/purge$/);
      if (method === 'POST' && portalPurgeMatch) {
        const { link } = authenticatePortal(req, state, urlObj);
        const sch = (state.retentionSchedules || []).find((s) => s.id === portalPurgeMatch[1]);
        if (!sch || sch.department.toLowerCase() !== link.department.toLowerCase()) {
          throw httpError(404, 'SCHEDULE_NOT_FOUND', 'Retention schedule not found in your department scope');
        }
        const body = await readJsonBody(req);
        const purge = executeRetentionPurge(state, sch.id, {
          ...body,
          executedBy: link.ownerEmail
        }, link.ownerEmail);
        saveAndBroadcast('retention.purge_executed', { purgeId: purge.id, scheduleId: sch.id, recordsPurged: purge.recordsPurged });
        await webhookEngine.dispatch(state, 'retention.purge_executed', { purgeId: purge.id, scheduleId: sch.id, recordsPurged: purge.recordsPurged });
        store.save();
        return sendJson(res, 201, {
          id: purge.id,
          scheduleId: purge.scheduleId,
          recordsPurged: purge.recordsPurged,
          status: purge.status,
          executedAt: purge.executedAt
        });
      }

      // All remaining /api/* routes require API Key authentication
      const auth = authenticateApiKey(req, state, urlObj);
      requireAuth(auth);

      if (method === 'GET' && pathname === '/api/stream') {
        sseHub.subscribe(res);
        return;
      }

      if (method === 'GET' && pathname === '/api/auth/me') {
        return sendJson(res, 200, { auth, org: state.org });
      }

      if (method === 'GET' && pathname === '/api/overview') {
        const posture = evaluateOrgPrivacyPosture(state);
        return sendJson(res, 200, {
          org: state.org,
          role: auth.role,
          posture,
          activeSigningKid: state.activeSigningKid,
          activeVaultKid: state.activeVaultKid,
          lastSweepAt: state.lastSweepAt,
          lastReadinessCertificate: state.lastReadinessCertificate
        });
      }

      // API Key Management (Admin only)
      if (method === 'GET' && pathname === '/api/keys') {
        requireAuth(auth, ['admin']);
        return sendJson(res, 200, {
          keys: (state.apiKeys || []).map((k) => ({
            id: k.id,
            label: k.label,
            role: k.role,
            prefix: k.prefix,
            active: k.active,
            createdAt: k.createdAt
          }))
        });
      }

      if (method === 'POST' && pathname === '/api/keys') {
        requireAuth(auth, ['admin']);
        const body = await readJsonBody(req);
        const role = ['admin', 'dpo', 'process_owner', 'auditor', 'observer'].includes(body.role) ? body.role : 'process_owner';
        const label = String(body.label || `${role} key`).trim();
        const generated = generateApiKey(role);
        const rec = {
          id: randomId('key'),
          label,
          role: generated.role,
          prefix: generated.prefix,
          hash: generated.hash,
          active: true,
          createdAt: new Date().toISOString()
        };
        state.apiKeys.push(rec);
        appendAudit(state, 'apikey.created', auth.actor, 'api_key', rec.id, { role: rec.role, label: rec.label });
        store.save();
        return sendJson(res, 201, {
          id: rec.id,
          label: rec.label,
          role: rec.role,
          prefix: rec.prefix,
          apiKey: generated.raw
        });
      }

      const keyDelMatch = pathname.match(/^\/api\/keys\/([^/]+)$/);
      if (method === 'DELETE' && keyDelMatch) {
        requireAuth(auth, ['admin']);
        const key = (state.apiKeys || []).find((k) => k.id === keyDelMatch[1]);
        if (!key) throw httpError(404, 'KEY_NOT_FOUND', 'API key not found');
        key.active = false;
        key.revokedAt = new Date().toISOString();
        appendAudit(state, 'apikey.revoked', auth.actor, 'api_key', key.id, { role: key.role, label: key.label });
        store.save();
        return sendJson(res, 200, { revoked: true, id: key.id });
      }

      // Cryptography & Key Rotation
      if (method === 'POST' && pathname === '/api/crypto/rotate-signing-key') {
        requireAuth(auth, ['admin', 'dpo']);
        const nextKey = generateEd25519Keypair();
        state.signingKeys.unshift(nextKey);
        if (state.signingKeys.length > 5) state.signingKeys.length = 5;
        state.activeSigningKid = nextKey.kid;
        appendAudit(state, 'crypto.signing_key_rotated', auth.actor, 'crypto', nextKey.kid, {
          totalActiveJwksKeys: state.signingKeys.length
        });
        saveAndBroadcast('crypto.signing_key_rotated', { kid: nextKey.kid });
        return sendJson(res, 200, {
          activeSigningKid: nextKey.kid,
          jwksCount: state.signingKeys.length
        });
      }

      if (method === 'POST' && pathname === '/api/crypto/rotate-vault-key') {
        requireAuth(auth, ['admin', 'dpo']);
        const newKey = generateVaultKey();
        const oldKeys = [...(state.vaultKeys || [])];
        state.vaultKeys.unshift(newKey);
        state.activeVaultKid = newKey.kid;

        let rewrappedCount = 0;
        for (const item of state.evidenceVault || []) {
          const aadContext = `${state.org.slug}:${item.entityType}:${item.entityId}:${item.id}`;
          const plaintext = decryptVaultBlob(item.envelope, oldKeys, aadContext);
          item.envelope = encryptVaultBlob(plaintext, newKey, aadContext);
          rewrappedCount += 1;
        }
        appendAudit(state, 'crypto.vault_key_rotated', auth.actor, 'crypto', newKey.kid, {
          rewrappedCount
        });
        saveAndBroadcast('crypto.vault_key_rotated', { kid: newKey.kid, rewrappedCount });
        return sendJson(res, 200, {
          activeVaultKid: newKey.kid,
          rewrappedCount
        });
      }

      if (method === 'POST' && pathname === '/api/crypto/verify-certificate') {
        const body = await readJsonBody(req);
        const result = verifyEd25519Certificate(body.certificate, buildPublicJwks(state), body.expectedTyp || null);
        return sendJson(res, 200, result);
      }

      // RoPA Art. 30 Register
      if (method === 'GET' && pathname === '/api/ropa') {
        const deptFilter = urlObj.searchParams.get('department');
        const statusFilter = urlObj.searchParams.get('status');
        let list = state.ropaActivities || [];
        if (deptFilter) list = list.filter((a) => a.department.toLowerCase() === deptFilter.toLowerCase());
        if (statusFilter) list = list.filter((a) => a.status.toUpperCase() === statusFilter.toUpperCase());
        const items = list.map((a) => {
          const gate = evaluateActivityLaunchGate(state, a.id);
          if (auth.role === 'observer') {
            return {
              ...a,
              ownerEmail: maskEmail(a.ownerEmail),
              internalLegalNotes: '[REDACTED_FOR_OBSERVER]',
              launchGate: { allowed: gate.allowed, gateStatus: gate.gateStatus, blockerCount: gate.blockers.length }
            };
          }
          return { ...a, launchGate: gate };
        });
        return sendJson(res, 200, { items, total: items.length });
      }

      if (method === 'POST' && pathname === '/api/ropa') {
        requireAuth(auth, ['admin', 'dpo', 'process_owner']);
        const body = await readJsonBody(req);
        const activity = createRopaActivity(state, body, auth.actor);
        saveAndBroadcast('ropa.created', { id: activity.id, code: activity.code, department: activity.department });
        await webhookEngine.dispatch(state, 'ropa.created', { id: activity.id, code: activity.code, name: activity.name });
        store.save();
        return sendJson(res, 201, activity);
      }

      const ropaGateMatch = pathname.match(/^\/api\/ropa\/([^/]+)\/launch-gate$/);
      if (method === 'GET' && ropaGateMatch) {
        const gate = evaluateActivityLaunchGate(state, ropaGateMatch[1]);
        return sendJson(res, 200, gate);
      }

      const ropaIdMatch = pathname.match(/^\/api\/ropa\/([^/]+)$/);
      if (method === 'GET' && ropaIdMatch) {
        const activity = (state.ropaActivities || []).find((a) => a.id === ropaIdMatch[1] || a.code === ropaIdMatch[1]);
        if (!activity) throw httpError(404, 'ROPA_NOT_FOUND', 'RoPA activity not found');
        const gate = evaluateActivityLaunchGate(state, activity.id);
        if (auth.role === 'observer') {
          return sendJson(res, 200, {
            ...activity,
            ownerEmail: maskEmail(activity.ownerEmail),
            internalLegalNotes: '[REDACTED_FOR_OBSERVER]',
            launchGate: gate
          });
        }
        return sendJson(res, 200, { ...activity, launchGate: gate });
      }

      if (method === 'PATCH' && ropaIdMatch) {
        requireAuth(auth, ['admin', 'dpo', 'process_owner']);
        const body = await readJsonBody(req);
        const updated = updateRopaActivity(state, ropaIdMatch[1], body, auth.actor);
        saveAndBroadcast('ropa.updated', { id: updated.id, code: updated.code });
        return sendJson(res, 200, updated);
      }

      // DPIA Risk Studio
      if (method === 'GET' && pathname === '/api/dpias') {
        const statusFilter = urlObj.searchParams.get('status');
        let list = state.dpias || [];
        if (statusFilter) list = list.filter((d) => d.status.toUpperCase() === statusFilter.toUpperCase());
        return sendJson(res, 200, { items: list, total: list.length });
      }

      if (method === 'POST' && pathname === '/api/dpias') {
        requireAuth(auth, ['admin', 'dpo', 'process_owner']);
        const body = await readJsonBody(req);
        const dpia = createDpia(state, body, auth.actor);
        saveAndBroadcast('dpia.created', { id: dpia.id, activityCode: dpia.activityCode, residualScore: dpia.residualScore });
        return sendJson(res, 201, dpia);
      }

      const dpiaDecisionMatch = pathname.match(/^\/api\/dpias\/([^/]+)\/decision$/);
      if (method === 'POST' && dpiaDecisionMatch) {
        requireAuth(auth, ['admin', 'dpo']);
        const body = await readJsonBody(req);
        const decided = decideDpia(state, dpiaDecisionMatch[1], body, auth.actor);
        saveAndBroadcast('dpia.decided', { id: decided.id, status: decided.status, certificateFingerprint: decided.certificateFingerprint });
        await webhookEngine.dispatch(state, `dpia.${decided.status.toLowerCase()}`, {
          dpiaId: decided.id,
          activityId: decided.activityId,
          status: decided.status,
          residualScore: decided.residualScore,
          certificateFingerprint: decided.certificateFingerprint
        });
        store.save();
        return sendJson(res, 200, decided);
      }

      const dpiaIdMatch = pathname.match(/^\/api\/dpias\/([^/]+)$/);
      if (method === 'PATCH' && dpiaIdMatch) {
        requireAuth(auth, ['admin', 'dpo', 'process_owner']);
        const body = await readJsonBody(req);
        const updated = updateDpia(state, dpiaIdMatch[1], body, auth.actor);
        saveAndBroadcast('dpia.updated', { id: updated.id, status: updated.status, residualScore: updated.residualScore });
        return sendJson(res, 200, updated);
      }

      // Cross-Border Transfer Impact Vault
      if (method === 'GET' && pathname === '/api/transfers') {
        const items = (state.transfers || []).map((t) => {
          const act = (state.ropaActivities || []).find((a) => a.id === t.activityId);
          return { ...t, assessment: evaluateTransferRisk(t, act) };
        });
        return sendJson(res, 200, { items, total: items.length });
      }

      if (method === 'POST' && pathname === '/api/transfers') {
        requireAuth(auth, ['admin', 'dpo', 'process_owner']);
        const body = await readJsonBody(req);
        const transfer = createTransfer(state, body, auth.actor);
        saveAndBroadcast('transfer.created', { id: transfer.id, destinationCountry: transfer.destinationCountry });
        return sendJson(res, 201, transfer);
      }

      const transferApproveMatch = pathname.match(/^\/api\/transfers\/([^/]+)\/approve$/);
      if (method === 'POST' && transferApproveMatch) {
        requireAuth(auth, ['admin', 'dpo']);
        const body = await readJsonBody(req);
        const approved = approveTransfer(state, transferApproveMatch[1], body, auth.actor);
        saveAndBroadcast('transfer.approved', { id: approved.id, certificateFingerprint: approved.certificateFingerprint });
        await webhookEngine.dispatch(state, 'transfer.approved', {
          transferId: approved.id,
          destinationCountry: approved.destinationCountry,
          transferMechanism: approved.transferMechanism,
          certificateFingerprint: approved.certificateFingerprint
        });
        store.save();
        return sendJson(res, 200, approved);
      }

      // Retention Schedules, Legal Holds & Purge Ledger
      if (method === 'GET' && pathname === '/api/retention/schedules') {
        const items = (state.retentionSchedules || []).map((s) => ({
          ...s,
          liveStatus: evaluateRetentionStatus(s, state.legalHolds || [])
        }));
        return sendJson(res, 200, { items, total: items.length });
      }

      if (method === 'POST' && pathname === '/api/retention/schedules') {
        requireAuth(auth, ['admin', 'dpo', 'process_owner']);
        const body = await readJsonBody(req);
        const sch = createRetentionSchedule(state, body, auth.actor);
        saveAndBroadcast('retention.schedule_created', { id: sch.id, activityCode: sch.activityCode });
        return sendJson(res, 201, { ...sch, liveStatus: evaluateRetentionStatus(sch, state.legalHolds || []) });
      }

      const purgeExecMatch = pathname.match(/^\/api\/retention\/schedules\/([^/]+)\/purge$/);
      if (method === 'POST' && purgeExecMatch) {
        requireAuth(auth, ['admin', 'dpo', 'process_owner']);
        const body = await readJsonBody(req);
        const purge = executeRetentionPurge(state, purgeExecMatch[1], body, auth.actor);
        saveAndBroadcast('retention.purge_executed', { id: purge.id, scheduleId: purge.scheduleId, recordsPurged: purge.recordsPurged });
        await webhookEngine.dispatch(state, 'retention.purge_executed', {
          purgeId: purge.id,
          scheduleId: purge.scheduleId,
          recordsPurged: purge.recordsPurged
        });
        store.save();
        return sendJson(res, 201, purge);
      }

      if (method === 'GET' && pathname === '/api/retention/purges') {
        return sendJson(res, 200, { items: state.purgeLogs || [], total: (state.purgeLogs || []).length });
      }

      const purgeCertMatch = pathname.match(/^\/api\/retention\/purges\/([^/]+)\/certify$/);
      if (method === 'POST' && purgeCertMatch) {
        requireAuth(auth, ['admin', 'dpo']);
        const body = await readJsonBody(req);
        const certified = certifyRetentionPurge(state, purgeCertMatch[1], body, auth.actor);
        saveAndBroadcast('retention.purge_certified', { id: certified.id, certificateFingerprint: certified.certificateFingerprint });
        await webhookEngine.dispatch(state, 'retention.purge_certified', {
          purgeId: certified.id,
          scheduleId: certified.scheduleId,
          recordsPurged: certified.recordsPurged,
          certificateFingerprint: certified.certificateFingerprint
        });
        store.save();
        return sendJson(res, 200, certified);
      }

      if (method === 'GET' && pathname === '/api/retention/legal-holds') {
        return sendJson(res, 200, { items: state.legalHolds || [], total: (state.legalHolds || []).length });
      }

      if (method === 'POST' && pathname === '/api/retention/legal-holds') {
        requireAuth(auth, ['admin', 'dpo']);
        const body = await readJsonBody(req);
        const hold = createLegalHold(state, body, auth.actor);
        saveAndBroadcast('legal_hold.placed', { id: hold.id, caseReference: hold.caseReference });
        return sendJson(res, 201, hold);
      }

      const holdReleaseMatch = pathname.match(/^\/api\/retention\/legal-holds\/([^/]+)\/release$/);
      if (method === 'POST' && holdReleaseMatch) {
        requireAuth(auth, ['admin', 'dpo']);
        const body = await readJsonBody(req);
        const released = releaseLegalHold(state, holdReleaseMatch[1], body, auth.actor);
        saveAndBroadcast('legal_hold.released', { id: released.id, caseReference: released.caseReference });
        return sendJson(res, 200, released);
      }

      // Encrypted Privacy Evidence Vault
      if (method === 'GET' && pathname === '/api/vault/evidence') {
        const items = (state.evidenceVault || []).map((e) => ({
          id: e.id,
          title: e.title,
          category: e.category,
          entityType: e.entityType,
          entityId: e.entityId,
          contentHash: e.contentHash,
          sizeBytes: e.sizeBytes,
          kid: e.envelope ? e.envelope.kid : null,
          uploadedBy: auth.role === 'observer' ? maskEmail(e.uploadedBy) : e.uploadedBy,
          createdAt: e.createdAt
        }));
        return sendJson(res, 200, { items, total: items.length, activeVaultKid: state.activeVaultKid });
      }

      if (method === 'POST' && pathname === '/api/vault/evidence') {
        requireAuth(auth, ['admin', 'dpo', 'process_owner']);
        const body = await readJsonBody(req);
        const stored = storeEvidenceItem(state, body, auth.actor);
        saveAndBroadcast('vault.evidence_stored', { id: stored.id, title: stored.title });
        return sendJson(res, 201, stored);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/evidence\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        requireAuth(auth, ['admin', 'dpo', 'auditor']);
        const decrypted = decryptEvidenceItem(state, vaultDecryptMatch[1], auth.actor);
        store.save();
        return sendJson(res, 200, decrypted);
      }

      // Compliance Posture, Governance Sweep & Org Readiness Cert
      if (method === 'GET' && pathname === '/api/compliance/posture') {
        return sendJson(res, 200, evaluateOrgPrivacyPosture(state));
      }

      if (method === 'POST' && pathname === '/api/compliance/sweep') {
        requireAuth(auth, ['admin', 'dpo']);
        const body = await readJsonBody(req);
        const sweep = await runGovernanceSweep(state, webhookEngine, sseHub, auth.actor, Boolean(body.force));
        store.save();
        return sendJson(res, 200, sweep);
      }

      if (method === 'POST' && pathname === '/api/compliance/readiness-certificate') {
        requireAuth(auth, ['admin', 'dpo']);
        const cert = issueRopaReadinessCertificate(state, auth.actor);
        saveAndBroadcast('compliance.readiness_certified', { fingerprint: cert.fingerprint, privacyScore: cert.payload.privacyScore });
        return sendJson(res, 201, cert);
      }

      // Portal Link Issuance & Revocation (Admin / DPO)
      if (method === 'GET' && pathname === '/api/portal-links') {
        requireAuth(auth, ['admin', 'dpo']);
        return sendJson(res, 200, {
          items: (state.portalLinks || []).map((l) => ({
            jti: l.jti,
            department: l.department,
            ownerEmail: l.ownerEmail,
            pinProtected: Boolean(l.pinHash),
            revoked: Boolean(l.revoked),
            createdAt: l.createdAt,
            expiresAt: l.expiresAt
          }))
        });
      }

      if (method === 'POST' && pathname === '/api/portal-links') {
        requireAuth(auth, ['admin', 'dpo']);
        const body = await readJsonBody(req);
        const department = String(body.department || '').trim();
        if (!department) throw httpError(400, 'VALIDATION_ERROR', 'department is required');
        const ownerEmail = String(body.ownerEmail || '').trim().toLowerCase();
        if (!ownerEmail || !ownerEmail.includes('@')) throw httpError(400, 'VALIDATION_ERROR', 'Valid ownerEmail is required');
        const pin = String(body.pin || '').trim();
        if (pin.length < 4) throw httpError(400, 'VALIDATION_ERROR', 'Access PIN must be at least 4 characters');
        const ttlSeconds = Math.max(300, Number(body.ttlSeconds || 86400 * 14));

        const signed = signToken({ department, ownerEmail }, state.portalSecret, ttlSeconds, 'PFOP1');
        const nowIso = new Date().toISOString();
        const expiresAt = new Date(signed.payload.exp * 1000).toISOString();
        const record = {
          jti: signed.payload.jti,
          department,
          ownerEmail,
          pinHash: hashPin(pin),
          revoked: false,
          createdBy: auth.actor,
          createdAt: nowIso,
          expiresAt
        };
        state.portalLinks.unshift(record);
        appendAudit(state, 'portal.link_created', auth.actor, 'portal_link', record.jti, {
          department,
          ownerEmail
        });
        store.save();
        return sendJson(res, 201, {
          jti: record.jti,
          department,
          ownerEmail,
          token: signed.token,
          portalUrl: `/portal?token=${encodeURIComponent(signed.token)}`,
          expiresAt
        });
      }

      const revokePortalMatch = pathname.match(/^\/api\/portal-links\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokePortalMatch) {
        requireAuth(auth, ['admin', 'dpo']);
        const jti = revokePortalMatch[1];
        const link = (state.portalLinks || []).find((l) => l.jti === jti);
        if (!link) throw httpError(404, 'PORTAL_LINK_NOT_FOUND', 'Portal link not found');
        link.revoked = true;
        link.revokedAt = new Date().toISOString();
        if (!state.revokedJtis.includes(jti)) state.revokedJtis.push(jti);
        appendAudit(state, 'portal.link_revoked', auth.actor, 'portal_link', jti, { department: link.department });
        store.save();
        return sendJson(res, 200, { revoked: true, jti });
      }

      // Webhooks Management
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(auth, ['admin', 'dpo']);
        return sendJson(res, 200, {
          items: (state.webhooks || []).map((w) => ({
            id: w.id,
            url: w.url,
            events: w.events,
            active: w.active,
            hasSecondarySecret: Boolean(w.secondarySecret),
            lastDeliveryAt: w.lastDeliveryAt || null,
            lastStatus: w.lastStatus || null,
            createdAt: w.createdAt
          }))
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requireAuth(auth, ['admin', 'dpo']);
        const body = await readJsonBody(req);
        let safeUrl;
        try {
          safeUrl = assertSafeWebhookUrl(body.url, { allowLoopback: allowLoopbackWebhooks });
        } catch (err) {
          throw httpError(400, 'SSRF_BLOCKED', err.message);
        }
        const secret = body.secret ? String(body.secret) : `whsec_${crypto.randomBytes(24).toString('hex')}`;
        const wh = {
          id: randomId('wh'),
          url: safeUrl,
          events: Array.isArray(body.events) && body.events.length > 0 ? body.events.map(String) : ['*'],
          secret,
          secondarySecret: null,
          secondaryExpiresAt: null,
          active: true,
          createdAt: new Date().toISOString()
        };
        state.webhooks.push(wh);
        appendAudit(state, 'webhook.created', auth.actor, 'webhook', wh.id, { url: wh.url, events: wh.events });
        store.save();
        return sendJson(res, 201, wh);
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        requireAuth(auth, ['admin', 'dpo']);
        const wh = (state.webhooks || []).find((w) => w.id === whRotateMatch[1]);
        if (!wh) throw httpError(404, 'WEBHOOK_NOT_FOUND', 'Webhook not found');
        wh.secondarySecret = wh.secret;
        wh.secondaryExpiresAt = addDaysIso(new Date().toISOString(), 1);
        wh.secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
        appendAudit(state, 'webhook.secret_rotated', auth.actor, 'webhook', wh.id, { graceUntil: wh.secondaryExpiresAt });
        store.save();
        return sendJson(res, 200, {
          id: wh.id,
          secret: wh.secret,
          secondaryGraceUntil: wh.secondaryExpiresAt
        });
      }

      const whDelMatch = pathname.match(/^\/api\/webhooks\/([^/]+)$/);
      if (method === 'DELETE' && whDelMatch) {
        requireAuth(auth, ['admin', 'dpo']);
        const idx = (state.webhooks || []).findIndex((w) => w.id === whDelMatch[1]);
        if (idx === -1) throw httpError(404, 'WEBHOOK_NOT_FOUND', 'Webhook not found');
        const [removed] = state.webhooks.splice(idx, 1);
        appendAudit(state, 'webhook.deleted', auth.actor, 'webhook', removed.id, { url: removed.url });
        store.save();
        return sendJson(res, 200, { deleted: true, id: removed.id });
      }

      if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
        requireAuth(auth, ['admin', 'dpo']);
        return sendJson(res, 200, { items: state.webhookDeliveries || [] });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requireAuth(auth, ['admin', 'dpo']);
        const delivery = (state.webhookDeliveries || []).find((d) => d.id === whReplayMatch[1]);
        if (!delivery) throw httpError(404, 'DELIVERY_NOT_FOUND', 'Webhook delivery not found');
        const wh = (state.webhooks || []).find((w) => w.id === delivery.webhookId);
        if (!wh) throw httpError(404, 'WEBHOOK_NOT_FOUND', 'Parent webhook no longer exists');
        const replayed = await webhookEngine.deliverOne(wh, delivery.event, delivery.payload);
        state.webhookDeliveries.unshift(replayed);
        store.save();
        return sendJson(res, 200, replayed);
      }

      // Exports & Audit
      if (method === 'GET' && pathname === '/api/exports/csv') {
        const dataset = urlObj.searchParams.get('dataset') || 'ropa';
        let csv;
        try {
          csv = exportCsv(state, dataset);
        } catch (err) {
          throw httpError(400, 'INVALID_DATASET', err.message);
        }
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': `attachment; filename="privacyforge-${dataset}.csv"`
        });
      }

      if (method === 'GET' && pathname === '/api/exports/regulator-pack.html') {
        const html = exportRegulatorPackHtml(state);
        return sendText(res, 200, html, 'text/html; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/exports/forensic.json') {
        requireAuth(auth, ['admin', 'dpo', 'auditor']);
        return sendJson(res, 200, exportForensicBundle(state));
      }

      if (method === 'GET' && pathname === '/api/audit') {
        const limit = Math.min(200, Math.max(1, Number(urlObj.searchParams.get('limit') || 50)));
        const entries = (state.auditLog || []).slice(-limit).reverse();
        return sendJson(res, 200, { items: entries, total: (state.auditLog || []).length });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        return sendJson(res, 200, verifyAuditChain(state.auditLog || []));
      }

      sendJson(res, 404, { error: 'NOT_FOUND', message: `Route ${method} ${pathname} not found` });
    } catch (err) {
      const status = err.statusCode || 500;
      const code = err.code || 'INTERNAL_ERROR';
      sendJson(res, status, {
        error: code,
        message: err.message || 'Internal server error',
        ...(err.details ? { details: err.details } : {})
      });
    }
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res);
  });

  return {
    server,
    store,
    state,
    sseHub,
    webhookEngine,
    close() {
      sseHub.closeAll();
      return new Promise((resolve) => server.close(resolve));
    }
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3939);
  const host = process.env.HOST || '127.0.0.1';
  const app = createPrivacyForgeApp();
  app.server.listen(port, host, () => {
    console.log(`PrivacyForge running at http://${host}:${port}`);
    console.log(`Demo Admin Key: ${app.state.demoKeys.admin}`);
    console.log(`Demo DPO Key:   ${app.state.demoKeys.dpo}`);
  });
}

module.exports = { createPrivacyForgeApp };
