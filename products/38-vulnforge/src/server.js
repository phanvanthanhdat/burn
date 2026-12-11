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
const { calculateCvss31, computeSlaStatus, DEFAULT_SLA_POLICY } = require('./risk-engine');
const { parseSarif210, ingestNormalizedFindings } = require('./sarif-engine');
const {
  httpError,
  createAsset,
  evaluateAssetSecurityGate,
  createEngagement,
  createFinding,
  triageFinding,
  submitFix,
  verifyRetest,
  requestRiskAcceptance,
  approveRiskAcceptance,
  storePocVaultItem,
  decryptPocVaultItem,
  sanitizeFindingForPortal
} = require('./finding-engine');
const { evaluateOrgPosture, runGovernanceSweep, issuePostureCertificate } = require('./compliance-engine');
const { exportCsv, exportEvidencePackHtml, exportPrometheusMetrics, exportForensicBundle } = require('./exporters');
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

function authenticateApiKey(req, state, urlObj) {
  const headerKey = req.headers['x-api-key']
    || (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
      ? req.headers.authorization.slice(7).trim()
      : '')
    || urlObj.searchParams.get('apiKey')
    || '';
  if (!headerKey) return null;
  const keyHash = sha256Hex(headerKey);
  const matched = (state.apiKeys || []).find((k) => k.active && k.hash === keyHash);
  if (!matched) return null;
  return {
    id: matched.id,
    name: matched.name,
    role: matched.role,
    actor: `${matched.role}:${matched.name}`
  };
}

function requireRoles(auth, allowedRoles) {
  if (!auth) throw httpError(401, 'UNAUTHORIZED', 'Valid X-API-Key is required');
  if (!allowedRoles.includes(auth.role)) {
    throw httpError(403, 'FORBIDDEN', `Role "${auth.role}" is not permitted for this action`);
  }
}

function authenticatePortal(req, state, urlObj) {
  const rawToken = req.headers['x-portal-token'] || urlObj.searchParams.get('token') || '';
  const check = verifyToken(rawToken, state.portalSecret, state.revokedPortalJtis || [], 'VFPP1');
  if (!check.valid) {
    throw httpError(401, check.code || 'PORTAL_UNAUTHORIZED', check.error || 'Invalid portal token');
  }
  const session = (state.portalSessions || []).find((s) => s.jti === check.payload.jti);
  if (!session || session.revoked) {
    throw httpError(401, 'TOKEN_REVOKED', 'Portal session has been revoked');
  }
  const pin = req.headers['x-portal-pin'] || urlObj.searchParams.get('pin') || '';
  if (session.pinHash && !verifyPin(pin, session.pinHash)) {
    throw httpError(401, 'PORTAL_PIN_REQUIRED', 'Valid portal access PIN is required');
  }
  return { payload: check.payload, session };
}

function createServer(options = {}) {
  const dataFile = options.dataFile !== undefined ? options.dataFile : null;
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks || process.env.VULNFORGE_ALLOW_LOOPBACK_WEBHOOKS === '1');
  const store = new AtomicJsonStore(dataFile, createSeedState);
  const state = store.load();
  const sseHub = new SseHub(100);
  const webhookEngine = new WebhookEngine({ allowLoopback: allowLoopbackWebhooks });

  function persist() {
    store.save();
  }

  function broadcastAndAudit(action, actor, targetType, targetId, details = {}) {
    const entry = appendAudit(state, action, actor, targetType, targetId, details);
    sseHub.broadcast('audit', { action, actor, targetType, targetId, seq: entry.seq });
    return entry;
  }

  function serveStatic(res, relPath, overrideContentType = null) {
    const safeRel = path.normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, '');
    const fullPath = path.join(PUBLIC_DIR, safeRel);
    if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
      sendJson(res, 404, { error: 'NOT_FOUND' });
      return;
    }
    const ext = path.extname(fullPath).toLowerCase();
    const contentType = overrideContentType || MIME_TYPES[ext] || 'application/octet-stream';
    const content = fs.readFileSync(fullPath);
    setSecurityHeaders(res, ext === '.html');
    res.writeHead(200, { 'Content-Type': contentType, 'Cache-Control': 'no-cache' });
    res.end(content);
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // --- PUBLIC & STATIC ROUTES ---
      if (method === 'GET' && pathname === '/') return serveStatic(res, 'index.html');
      if (method === 'GET' && pathname === '/portal') return serveStatic(res, 'portal.html');
      if (method === 'GET' && pathname === '/styles.css') return serveStatic(res, 'styles.css');
      if (method === 'GET' && pathname === '/app.js') return serveStatic(res, 'app.js');
      if (method === 'GET' && pathname === '/portal.js') return serveStatic(res, 'portal.js');
      if (method === 'GET' && (pathname === '/widget.js' || /^\/widget\/[^/]+\.js$/.test(pathname))) {
        return serveStatic(res, 'widget.js', 'application/javascript; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          ok: true,
          product: 'VulnForge',
          version: state.version,
          org: state.org.name,
          ts: new Date().toISOString()
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, {
          activeKid: state.activeSigningKid,
          keys: (state.signingKeys || []).map((k) => ({
            kid: k.kid,
            alg: k.alg,
            kty: k.kty,
            crv: k.crv,
            x: k.x,
            use: k.use,
            createdAt: k.createdAt
          }))
        });
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const posture = evaluateOrgPosture(state);
        return sendJson(res, 200, {
          org: state.org.name,
          slug: state.org.slug,
          postureScore: posture.postureScore,
          slaCompliancePct: posture.slaCompliancePct,
          openKevZero: posture.kevOpenCount === 0,
          verifiedRetestsCount: posture.passedRetestsCount,
          frameworkControls: posture.frameworkControls.map((c) => ({ framework: c.framework, status: c.status })),
          activeSigningKid: state.activeSigningKid,
          evaluatedAt: posture.evaluatedAt
        });
      }

      if (method === 'GET' && pathname === '/api/bootstrap-demo') {
        // Exposes demo keys ONLY when enabled (default enabled for local studio & self-hosted quickstart; disable via VULNFORGE_DISABLE_DEMO_BOOTSTRAP=1)
        if (process.env.VULNFORGE_DISABLE_DEMO_BOOTSTRAP === '1') {
          return sendJson(res, 403, { error: 'DEMO_BOOTSTRAP_DISABLED' });
        }
        return sendJson(res, 200, {
          org: state.org,
          keys: state.bootstrapRawKeys || {}
        });
      }

      // --- PUBLIC CVSS v3.1 CALCULATOR ---
      if (method === 'POST' && pathname === '/api/cvss/calculate') {
        const body = await readJsonBody(req);
        const result = calculateCvss31(body.vector);
        if (!result.valid) {
          return sendJson(res, 400, { error: 'INVALID_CVSS_VECTOR', message: result.error });
        }
        return sendJson(res, 200, result);
      }

      // --- PUBLIC OFFLINE CERTIFICATE VERIFIER HELPER ---
      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const expectedTyp = body.typ || null;
        const result = verifyEd25519Certificate(body.certificate, state.signingKeys, expectedTyp);
        return sendJson(res, result.valid ? 200 : 400, result);
      }

      // --- ZERO-LEAKAGE EXTERNAL PENTESTER PORTAL ROUTES (VFPP1 + PIN) ---
      if (method === 'GET' && pathname === '/api/portal/engagement') {
        const { payload } = authenticatePortal(req, state, urlObj);
        const engagement = (state.engagements || []).find((e) => e.id === payload.engagementId);
        if (!engagement) throw httpError(404, 'ENGAGEMENT_NOT_FOUND', 'Engagement not found');
        const scopedAssets = (state.assets || [])
          .filter((a) => engagement.scopeAssetIds.includes(a.id))
          .map((a) => ({ id: a.id, name: a.name, type: a.type, exposure: a.exposure, tier: a.tier, frameworks: a.frameworks }));
        const scopedFindings = (state.findings || [])
          .filter((f) => f.engagementId === engagement.id)
          .map(sanitizeFindingForPortal);
        return sendJson(res, 200, {
          org: { name: state.org.name, securityContact: state.org.securityContact },
          pentesterEmail: payload.pentesterEmail,
          engagement: {
            id: engagement.id,
            name: engagement.name,
            vendorName: engagement.vendorName,
            status: engagement.status,
            startDate: engagement.startDate,
            endDate: engagement.endDate
          },
          assets: scopedAssets,
          findings: scopedFindings
        });
      }

      if (method === 'POST' && pathname === '/api/portal/findings') {
        const { payload } = authenticatePortal(req, state, urlObj);
        const engagement = (state.engagements || []).find((e) => e.id === payload.engagementId);
        if (!engagement) throw httpError(404, 'ENGAGEMENT_NOT_FOUND', 'Engagement not found');
        const body = await readJsonBody(req);
        if (!engagement.scopeAssetIds.includes(body.assetId)) {
          throw httpError(403, 'ASSET_OUT_OF_SCOPE', 'Target asset is outside pentest engagement scope');
        }
        const finding = createFinding(state, {
          ...body,
          engagementId: engagement.id,
          source: 'pentest_portal',
          toolName: engagement.vendorName,
          reportedBy: payload.pentesterEmail,
          internalNotes: '' // pentesters cannot set internal notes
        }, payload.pentesterEmail);
        broadcastAndAudit('PORTAL_FINDING_SUBMITTED', payload.pentesterEmail, 'finding', finding.id, {
          refCode: finding.refCode,
          engagementId: engagement.id,
          effectiveSeverity: finding.effectiveSeverity
        });
        persist();
        await webhookEngine.dispatch(state, 'finding.created', {
          findingId: finding.id,
          refCode: finding.refCode,
          effectiveSeverity: finding.effectiveSeverity,
          isKev: finding.isKev,
          via: 'pentest_portal'
        });
        persist();
        return sendJson(res, 201, { finding: sanitizeFindingForPortal(finding) });
      }

      const portalRetestMatch = pathname.match(/^\/api\/portal\/findings\/([^/]+)\/retest$/);
      if (method === 'POST' && portalRetestMatch) {
        const { payload } = authenticatePortal(req, state, urlObj);
        const findingId = decodeURIComponent(portalRetestMatch[1]);
        const target = (state.findings || []).find((f) => f.id === findingId);
        if (!target || target.engagementId !== payload.engagementId) {
          throw httpError(404, 'FINDING_NOT_FOUND', 'Finding not found in this engagement scope');
        }
        const body = await readJsonBody(req);
        const result = verifyRetest(state, findingId, {
          outcome: body.outcome,
          notes: body.notes,
          evidenceSummary: body.evidenceSummary,
          verifierEmail: payload.pentesterEmail,
          verifierRole: 'external_pentester'
        }, payload.pentesterEmail);
        broadcastAndAudit('PORTAL_RETEST_VERIFIED', payload.pentesterEmail, 'finding', findingId, {
          outcome: result.retest.outcome,
          certFingerprint: result.certificate ? result.certificate.fingerprint : null
        });
        persist();
        await webhookEngine.dispatch(state, result.retest.outcome === 'pass' ? 'finding.verified_fixed' : 'finding.retest_failed', {
          findingId: result.finding.id,
          refCode: result.finding.refCode,
          verifierEmail: payload.pentesterEmail,
          outcome: result.retest.outcome
        });
        persist();
        return sendJson(res, 200, {
          finding: sanitizeFindingForPortal(result.finding),
          retest: result.retest,
          certificate: result.certificate
        });
      }

      // --- AUTHENTICATED API ROUTES ---
      const auth = authenticateApiKey(req, state, urlObj);

      if (method === 'GET' && pathname === '/metrics') {
        requireRoles(auth, ['admin', 'security_engineer', 'observer']);
        return sendText(res, 200, exportPrometheusMetrics(state), 'text/plain; version=0.0.4; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/stream') {
        requireRoles(auth, ['admin', 'security_engineer', 'engineering_lead', 'external_pentester', 'observer']);
        sseHub.subscribe(res);
        return;
      }

      if (method === 'GET' && pathname === '/api/dashboard') {
        requireRoles(auth, ['admin', 'security_engineer', 'engineering_lead', 'external_pentester', 'observer']);
        const posture = evaluateOrgPosture(state);
        return sendJson(res, 200, {
          org: state.org,
          role: auth.role,
          slaPolicy: state.slaPolicy,
          activeSigningKid: state.activeSigningKid,
          activeVaultKid: state.activeVaultKid,
          posture,
          recentAudit: (state.auditLog || []).slice(-12).reverse(),
          recentCertificates: (state.postureCertificates || []).slice(0, 5)
        });
      }

      // --- SLA POLICY ---
      if (method === 'PATCH' && pathname === '/api/sla-policy') {
        requireRoles(auth, ['admin', 'security_engineer']);
        const body = await readJsonBody(req);
        const numericFields = ['criticalDays', 'kevCriticalDays', 'highDays', 'mediumDays', 'lowDays', 'infoDays', 'staleRetestDays'];
        for (const field of numericFields) {
          if (body[field] !== undefined) {
            const v = Number(body[field]);
            if (!Number.isFinite(v) || v < 1 || v > 730) {
              throw httpError(400, 'INVALID_SLA_VALUE', `${field} must be between 1 and 730 days`);
            }
            state.slaPolicy[field] = Math.round(v);
          }
        }
        if (body.maxWaiverDays && typeof body.maxWaiverDays === 'object') {
          state.slaPolicy.maxWaiverDays = {
            ...DEFAULT_SLA_POLICY.maxWaiverDays,
            ...(state.slaPolicy.maxWaiverDays || {}),
            ...body.maxWaiverDays
          };
        }
        broadcastAndAudit('SLA_POLICY_UPDATED', auth.actor, 'sla_policy', 'default', state.slaPolicy);
        persist();
        return sendJson(res, 200, { slaPolicy: state.slaPolicy });
      }

      // --- ASSETS & CI/CD SECURITY GATE ---
      if (method === 'GET' && pathname === '/api/assets') {
        requireRoles(auth, ['admin', 'security_engineer', 'engineering_lead', 'external_pentester', 'observer']);
        const assets = (state.assets || []).map((a) => ({
          ...a,
          gate: evaluateAssetSecurityGate(state, a.id)
        }));
        return sendJson(res, 200, { assets });
      }

      if (method === 'POST' && pathname === '/api/assets') {
        requireRoles(auth, ['admin', 'security_engineer']);
        const body = await readJsonBody(req);
        const asset = createAsset(state, body, auth.actor);
        broadcastAndAudit('ASSET_CREATED', auth.actor, 'asset', asset.id, { name: asset.name, exposure: asset.exposure, tier: asset.tier });
        persist();
        return sendJson(res, 201, { asset, gate: evaluateAssetSecurityGate(state, asset.id) });
      }

      const assetGateMatch = pathname.match(/^\/api\/assets\/([^/]+)\/security-gate$/);
      if (method === 'GET' && assetGateMatch) {
        requireRoles(auth, ['admin', 'security_engineer', 'engineering_lead', 'observer']);
        const assetId = decodeURIComponent(assetGateMatch[1]);
        const gate = evaluateAssetSecurityGate(state, assetId, {
          maxCritical: urlObj.searchParams.has('maxCritical') ? Number(urlObj.searchParams.get('maxCritical')) : undefined,
          maxHigh: urlObj.searchParams.has('maxHigh') ? Number(urlObj.searchParams.get('maxHigh')) : undefined,
          minScore: urlObj.searchParams.has('minScore') ? Number(urlObj.searchParams.get('minScore')) : undefined,
          blockOnKev: urlObj.searchParams.get('blockOnKev') !== 'false',
          blockOnSlaBreach: urlObj.searchParams.get('blockOnSlaBreach') !== 'false'
        });
        return sendJson(res, 200, { gate });
      }

      // --- ENGAGEMENTS & PORTAL ISSUANCE ---
      if (method === 'GET' && pathname === '/api/engagements') {
        requireRoles(auth, ['admin', 'security_engineer', 'engineering_lead', 'external_pentester', 'observer']);
        const engagements = (state.engagements || []).map((e) => ({
          ...e,
          findingCount: (state.findings || []).filter((f) => f.engagementId === e.id).length,
          activePortalLinks: (state.portalSessions || [])
            .filter((s) => s.engagementId === e.id && !s.revoked)
            .map((s) => ({ jti: s.jti, pentesterEmail: s.pentesterEmail, expiresAt: s.expiresAt, createdAt: s.createdAt }))
        }));
        return sendJson(res, 200, { engagements });
      }

      if (method === 'POST' && pathname === '/api/engagements') {
        requireRoles(auth, ['admin', 'security_engineer']);
        const body = await readJsonBody(req);
        const engagement = createEngagement(state, body, auth.actor);
        broadcastAndAudit('ENGAGEMENT_CREATED', auth.actor, 'engagement', engagement.id, { name: engagement.name, vendor: engagement.vendorName });
        persist();
        return sendJson(res, 201, { engagement });
      }

      const portalLinkMatch = pathname.match(/^\/api\/engagements\/([^/]+)\/portal-link$/);
      if (method === 'POST' && portalLinkMatch) {
        requireRoles(auth, ['admin', 'security_engineer']);
        const engagementId = decodeURIComponent(portalLinkMatch[1]);
        const engagement = (state.engagements || []).find((e) => e.id === engagementId);
        if (!engagement) throw httpError(404, 'ENGAGEMENT_NOT_FOUND', `Engagement not found: ${engagementId}`);
        const body = await readJsonBody(req);
        const pentesterEmail = String(body.pentesterEmail || engagement.leadPentesterEmail || '').trim().toLowerCase();
        if (!pentesterEmail) throw httpError(400, 'PENTESTER_EMAIL_REQUIRED', 'pentesterEmail is required');
        const pin = String(body.pin || crypto.randomInt(100000, 999999));
        const ttlHours = Math.max(1, Math.min(720, Number(body.ttlHours) || 168));
        const signed = signToken({ engagementId, pentesterEmail }, state.portalSecret, ttlHours * 3600, 'VFPP1');
        const session = {
          jti: signed.payload.jti,
          engagementId,
          pentesterEmail,
          pinHash: hashPin(pin),
          revoked: false,
          expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
          createdBy: auth.actor,
          createdAt: new Date().toISOString()
        };
        state.portalSessions.push(session);
        broadcastAndAudit('PORTAL_LINK_ISSUED', auth.actor, 'engagement', engagementId, { jti: session.jti, pentesterEmail });
        persist();
        return sendJson(res, 201, {
          jti: session.jti,
          token: signed.token,
          pin,
          portalPath: `/portal?token=${encodeURIComponent(signed.token)}`,
          expiresAt: session.expiresAt
        });
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        requireRoles(auth, ['admin', 'security_engineer']);
        const body = await readJsonBody(req);
        const jti = String(body.jti || '').trim();
        if (!jti) throw httpError(400, 'JTI_REQUIRED', 'jti is required');
        if (!state.revokedPortalJtis.includes(jti)) state.revokedPortalJtis.push(jti);
        const session = (state.portalSessions || []).find((s) => s.jti === jti);
        if (session) session.revoked = true;
        broadcastAndAudit('PORTAL_LINK_REVOKED', auth.actor, 'portal_session', jti, {});
        persist();
        return sendJson(res, 200, { revoked: true, jti });
      }

      // --- FINDINGS & SARIF INGEST ---
      if (method === 'GET' && pathname === '/api/findings') {
        requireRoles(auth, ['admin', 'security_engineer', 'engineering_lead', 'external_pentester', 'observer']);
        const assetFilter = urlObj.searchParams.get('assetId');
        const statusFilter = urlObj.searchParams.get('status');
        const severityFilter = urlObj.searchParams.get('severity');
        const kevFilter = urlObj.searchParams.get('kev');
        const engagementFilter = urlObj.searchParams.get('engagementId');

        let list = (state.findings || []).map((f) => ({
          ...f,
          sla: computeSlaStatus(f, state.slaPolicy)
        }));
        if (assetFilter) list = list.filter((f) => f.assetId === assetFilter);
        if (statusFilter) list = list.filter((f) => f.status === statusFilter);
        if (severityFilter) list = list.filter((f) => (f.effectiveSeverity || f.severity) === severityFilter);
        if (kevFilter === 'true') list = list.filter((f) => f.isKev);
        if (engagementFilter) list = list.filter((f) => f.engagementId === engagementFilter);
        list.sort((a, b) => (b.compositeRiskScore || 0) - (a.compositeRiskScore || 0));
        return sendJson(res, 200, { findings: list });
      }

      if (method === 'POST' && pathname === '/api/findings') {
        requireRoles(auth, ['admin', 'security_engineer', 'external_pentester']);
        const body = await readJsonBody(req);
        const finding = createFinding(state, body, auth.actor);
        broadcastAndAudit('FINDING_CREATED', auth.actor, 'finding', finding.id, {
          refCode: finding.refCode,
          assetId: finding.assetId,
          effectiveSeverity: finding.effectiveSeverity,
          isKev: finding.isKev
        });
        persist();
        await webhookEngine.dispatch(state, 'finding.created', {
          findingId: finding.id,
          refCode: finding.refCode,
          assetId: finding.assetId,
          effectiveSeverity: finding.effectiveSeverity,
          compositeRiskScore: finding.compositeRiskScore,
          isKev: finding.isKev
        });
        persist();
        return sendJson(res, 201, { finding: { ...finding, sla: computeSlaStatus(finding, state.slaPolicy) } });
      }

      if (method === 'POST' && pathname === '/api/ingest/sarif') {
        requireRoles(auth, ['admin', 'security_engineer']);
        const body = await readJsonBody(req);
        const assetId = String(body.assetId || '').trim();
        if (!assetId) throw httpError(400, 'ASSET_ID_REQUIRED', 'assetId is required for SARIF ingest');
        const sarifDoc = body.sarif || body;
        let items;
        try {
          items = parseSarif210(sarifDoc);
        } catch (err) {
          throw httpError(400, 'INVALID_SARIF', err.message);
        }
        const summary = ingestNormalizedFindings(state, {
          assetId,
          engagementId: body.engagementId || null,
          items,
          actor: auth.actor
        });
        broadcastAndAudit('SARIF_INGESTED', auth.actor, 'asset', assetId, {
          totalProcessed: summary.totalProcessed,
          created: summary.createdCount,
          deduplicated: summary.deduplicatedCount,
          reopenedRegressions: summary.reopenedRegressionCount
        });
        persist();
        if (summary.reopenedRegressionCount > 0) {
          await webhookEngine.dispatch(state, 'finding.regression_reopened', {
            assetId,
            reopenedCount: summary.reopenedRegressionCount,
            findingRefs: summary.reopenedRegressions.map((f) => f.refCode)
          });
          persist();
        }
        return sendJson(res, 200, { summary });
      }

      const findingDetailMatch = pathname.match(/^\/api\/findings\/([^/]+)$/);
      if (method === 'GET' && findingDetailMatch) {
        requireRoles(auth, ['admin', 'security_engineer', 'engineering_lead', 'external_pentester', 'observer']);
        const findingId = decodeURIComponent(findingDetailMatch[1]);
        const finding = (state.findings || []).find((f) => f.id === findingId);
        if (!finding) throw httpError(404, 'FINDING_NOT_FOUND', `Finding not found: ${findingId}`);
        const vaultItems = (state.pocVault || [])
          .filter((v) => v.findingId === finding.id)
          .map((v) => ({ id: v.id, title: v.title, contentType: v.contentType, byteLength: v.byteLength, kid: v.envelope.kid, createdAt: v.createdAt }));
        const findingRetests = (state.retests || []).filter((r) => r.findingId === finding.id);
        const findingWaivers = (state.waivers || []).filter((w) => w.findingId === finding.id);
        return sendJson(res, 200, {
          finding: { ...finding, sla: computeSlaStatus(finding, state.slaPolicy) },
          vaultItems,
          retests: findingRetests,
          waivers: findingWaivers
        });
      }

      const triageMatch = pathname.match(/^\/api\/findings\/([^/]+)\/triage$/);
      if (method === 'PATCH' && triageMatch) {
        requireRoles(auth, ['admin', 'security_engineer']);
        const findingId = decodeURIComponent(triageMatch[1]);
        const body = await readJsonBody(req);
        const finding = triageFinding(state, findingId, body, auth.actor);
        broadcastAndAudit('FINDING_TRIAGED', auth.actor, 'finding', finding.id, { status: finding.status, effectiveSeverity: finding.effectiveSeverity });
        persist();
        return sendJson(res, 200, { finding: { ...finding, sla: computeSlaStatus(finding, state.slaPolicy) } });
      }

      const submitFixMatch = pathname.match(/^\/api\/findings\/([^/]+)\/submit-fix$/);
      if (method === 'POST' && submitFixMatch) {
        requireRoles(auth, ['admin', 'security_engineer', 'engineering_lead']);
        const findingId = decodeURIComponent(submitFixMatch[1]);
        const body = await readJsonBody(req);
        const finding = submitFix(state, findingId, body, auth.actor);
        broadcastAndAudit('FIX_SUBMITTED', finding.fixedBy, 'finding', finding.id, { commitSha: finding.fixCommitSha });
        persist();
        await webhookEngine.dispatch(state, 'finding.ready_for_retest', {
          findingId: finding.id,
          refCode: finding.refCode,
          fixedBy: finding.fixedBy,
          commitSha: finding.fixCommitSha
        });
        persist();
        return sendJson(res, 200, { finding: { ...finding, sla: computeSlaStatus(finding, state.slaPolicy) } });
      }

      const retestMatch = pathname.match(/^\/api\/findings\/([^/]+)\/retest$/);
      if (method === 'POST' && retestMatch) {
        requireRoles(auth, ['admin', 'security_engineer', 'external_pentester']);
        const findingId = decodeURIComponent(retestMatch[1]);
        const body = await readJsonBody(req);
        const result = verifyRetest(state, findingId, { ...body, verifierRole: auth.role }, auth.actor);
        broadcastAndAudit(
          result.retest.outcome === 'pass' ? 'RETEST_VERIFIED_FIXED' : 'RETEST_FAILED',
          result.retest.verifierEmail,
          'finding',
          findingId,
          { outcome: result.retest.outcome, certFingerprint: result.certificate ? result.certificate.fingerprint : null }
        );
        persist();
        await webhookEngine.dispatch(state, result.retest.outcome === 'pass' ? 'finding.verified_fixed' : 'finding.retest_failed', {
          findingId: result.finding.id,
          refCode: result.finding.refCode,
          verifierEmail: result.retest.verifierEmail,
          outcome: result.retest.outcome,
          certificateFingerprint: result.certificate ? result.certificate.fingerprint : null
        });
        persist();
        return sendJson(res, 200, {
          finding: { ...result.finding, sla: computeSlaStatus(result.finding, state.slaPolicy) },
          retest: result.retest,
          certificate: result.certificate
        });
      }

      // --- RISK ACCEPTANCE / WAIVERS (VFRA1) ---
      if (method === 'GET' && pathname === '/api/waivers') {
        requireRoles(auth, ['admin', 'security_engineer', 'engineering_lead', 'observer']);
        return sendJson(res, 200, { waivers: state.waivers || [] });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        requireRoles(auth, ['admin', 'security_engineer', 'engineering_lead']);
        const body = await readJsonBody(req);
        const waiver = requestRiskAcceptance(state, body, auth.actor);
        broadcastAndAudit('RISK_ACCEPTANCE_REQUESTED', waiver.requesterEmail, 'waiver', waiver.id, {
          findingId: waiver.findingId,
          durationDays: waiver.durationDays
        });
        persist();
        return sendJson(res, 201, { waiver });
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/decision$/);
      if (method === 'POST' && waiverApproveMatch) {
        requireRoles(auth, ['admin', 'security_engineer']);
        const waiverId = decodeURIComponent(waiverApproveMatch[1]);
        const body = await readJsonBody(req);
        const result = approveRiskAcceptance(state, waiverId, body, auth.actor);
        broadcastAndAudit(
          result.waiver.status === 'approved' ? 'RISK_ACCEPTANCE_APPROVED' : 'RISK_ACCEPTANCE_REJECTED',
          result.waiver.approverEmail,
          'waiver',
          waiverId,
          { status: result.waiver.status, certFingerprint: result.certificate ? result.certificate.fingerprint : null }
        );
        persist();
        await webhookEngine.dispatch(state, `waiver.${result.waiver.status}`, {
          waiverId: result.waiver.id,
          findingId: result.waiver.findingId,
          status: result.waiver.status,
          expiresAt: result.waiver.expiresAt
        });
        persist();
        return sendJson(res, 200, result);
      }

      // --- AES-256-GCM POC VAULT & ZERO-DOWNTIME KEK ROTATION ---
      if (method === 'GET' && pathname === '/api/vault') {
        requireRoles(auth, ['admin', 'security_engineer', 'engineering_lead', 'observer']);
        const items = (state.pocVault || []).map((v) => ({
          id: v.id,
          findingId: v.findingId,
          title: v.title,
          contentType: v.contentType,
          byteLength: v.byteLength,
          kid: v.envelope ? v.envelope.kid : null,
          alg: v.envelope ? v.envelope.alg : null,
          createdBy: v.createdBy,
          createdAt: v.createdAt
        }));
        return sendJson(res, 200, { activeVaultKid: state.activeVaultKid, items });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        requireRoles(auth, ['admin', 'security_engineer', 'external_pentester']);
        const body = await readJsonBody(req);
        const finding = (state.findings || []).find((f) => f.id === body.findingId);
        if (!finding) throw httpError(404, 'FINDING_NOT_FOUND', `Finding not found: ${body.findingId}`);
        if (!body.payload) throw httpError(400, 'PAYLOAD_REQUIRED', 'PoC payload text is required');
        const item = storePocVaultItem(state, {
          findingId: finding.id,
          title: body.title || `${finding.refCode} PoC Evidence`,
          contentType: body.contentType || 'text/plain',
          payload: String(body.payload)
        }, auth.actor);
        finding.vaultItemIds = finding.vaultItemIds || [];
        finding.vaultItemIds.push(item.id);
        broadcastAndAudit('POC_VAULT_STORED', auth.actor, 'poc_vault', item.id, { findingId: finding.id, kid: item.envelope.kid });
        persist();
        return sendJson(res, 201, {
          item: { id: item.id, findingId: item.findingId, title: item.title, contentType: item.contentType, kid: item.envelope.kid, byteLength: item.byteLength }
        });
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'GET' && vaultDecryptMatch) {
        // Observers and engineering leads cannot decrypt raw exploit PoCs unless admin/security_engineer
        requireRoles(auth, ['admin', 'security_engineer']);
        const vaultItemId = decodeURIComponent(vaultDecryptMatch[1]);
        const decrypted = decryptPocVaultItem(state, vaultItemId);
        broadcastAndAudit('POC_VAULT_DECRYPTED', auth.actor, 'poc_vault', vaultItemId, { findingId: decrypted.findingId });
        persist();
        return sendJson(res, 200, { item: decrypted });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-key') {
        requireRoles(auth, ['admin']);
        const newKey = generateVaultKey(randomId('vfv'));
        state.vaultKeys.push(newKey);
        state.activeVaultKid = newKey.kid;
        let rewrapped = 0;
        for (const item of state.pocVault || []) {
          const plain = decryptVaultBlob(item.envelope, state.vaultKeys, item.aadContext);
          item.envelope = encryptVaultBlob(plain, newKey, item.aadContext);
          rewrapped += 1;
        }
        broadcastAndAudit('VAULT_KEY_ROTATED', auth.actor, 'vault', newKey.kid, { rewrappedCount: rewrapped });
        persist();
        return sendJson(res, 200, { activeVaultKid: newKey.kid, rewrappedCount: rewrapped, totalKeys: state.vaultKeys.length });
      }

      // --- ED25519 JWKS ROTATION & POSTURE CERTIFICATES ---
      if (method === 'POST' && pathname === '/api/keys/rotate-signing') {
        requireRoles(auth, ['admin']);
        const nextKey = generateEd25519Keypair(randomId('vfk'));
        state.signingKeys.push(nextKey);
        state.activeSigningKid = nextKey.kid;
        broadcastAndAudit('SIGNING_KEY_ROTATED', auth.actor, 'jwks', nextKey.kid, { totalKeys: state.signingKeys.length });
        persist();
        return sendJson(res, 200, { activeSigningKid: nextKey.kid, totalKeys: state.signingKeys.length });
      }

      if (method === 'POST' && pathname === '/api/certificates/posture') {
        requireRoles(auth, ['admin', 'security_engineer']);
        const result = issuePostureCertificate(state, auth.actor);
        broadcastAndAudit('POSTURE_CERT_ISSUED', auth.actor, 'certificate', result.record.id, {
          postureScore: result.record.postureScore,
          fingerprint: result.record.fingerprint
        });
        persist();
        return sendJson(res, 201, result);
      }

      // --- GOVERNANCE SLA SWEEP ---
      if (method === 'POST' && pathname === '/api/governance/sweep') {
        requireRoles(auth, ['admin', 'security_engineer']);
        const body = await readJsonBody(req);
        const sweep = runGovernanceSweep(state, {
          force: Boolean(body.force),
          nowIso: body.nowIso || new Date().toISOString()
        });
        broadcastAndAudit('GOVERNANCE_SWEEP_EXECUTED', auth.actor, 'governance', 'sla_sweep', {
          alertsEmitted: sweep.alertsEmitted,
          expiredWaiversReopenedCount: sweep.expiredWaiversReopenedCount,
          force: sweep.force
        });
        persist();
        for (const alert of sweep.alerts) {
          await webhookEngine.dispatch(state, alert.eventType, alert.payload);
        }
        if (sweep.alerts.length > 0) persist();
        return sendJson(res, 200, { sweep });
      }

      // --- API KEYS MANAGEMENT ---
      if (method === 'GET' && pathname === '/api/api-keys') {
        requireRoles(auth, ['admin']);
        const keys = (state.apiKeys || []).map((k) => ({
          id: k.id,
          name: k.name,
          role: k.role,
          prefix: k.prefix,
          active: k.active,
          createdAt: k.createdAt
        }));
        return sendJson(res, 200, { apiKeys: keys });
      }

      if (method === 'POST' && pathname === '/api/api-keys') {
        requireRoles(auth, ['admin']);
        const body = await readJsonBody(req);
        const role = String(body.role || 'security_engineer');
        const generated = generateApiKey(role);
        const rec = {
          id: randomId('key'),
          name: String(body.name || `${role} key`),
          role: generated.role,
          prefix: generated.prefix,
          hash: generated.hash,
          active: true,
          createdAt: new Date().toISOString()
        };
        state.apiKeys.push(rec);
        broadcastAndAudit('API_KEY_CREATED', auth.actor, 'api_key', rec.id, { role: rec.role, prefix: rec.prefix });
        persist();
        return sendJson(res, 201, { id: rec.id, name: rec.name, role: rec.role, prefix: rec.prefix, rawKey: generated.raw });
      }

      // --- WEBHOOKS (SSRF-GUARDED + DUAL-SECRET ROTATION + REPLAY) ---
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireRoles(auth, ['admin', 'security_engineer', 'observer']);
        const webhooks = (state.webhooks || []).map((w) => ({
          id: w.id,
          name: w.name,
          url: w.url,
          events: w.events,
          active: w.active,
          hasSecondarySecret: Boolean(w.secondarySecret),
          lastDeliveryAt: w.lastDeliveryAt || null,
          lastStatus: w.lastStatus || null,
          createdAt: w.createdAt
        }));
        return sendJson(res, 200, { webhooks, deliveries: (state.webhookDeliveries || []).slice(0, 30) });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requireRoles(auth, ['admin', 'security_engineer']);
        const body = await readJsonBody(req);
        try {
          assertSafeWebhookUrl(body.url, { allowLoopback: allowLoopbackWebhooks });
        } catch (err) {
          throw httpError(400, 'SSRF_BLOCKED', err.message);
        }
        const secret = `vfwh_${crypto.randomBytes(20).toString('hex')}`;
        const webhook = {
          id: randomId('whk'),
          name: String(body.name || 'Security Alert Webhook'),
          url: String(body.url),
          events: Array.isArray(body.events) && body.events.length > 0 ? body.events.map(String) : ['*'],
          secret,
          secondarySecret: null,
          active: true,
          lastDeliveryAt: null,
          lastStatus: null,
          createdBy: auth.actor,
          createdAt: new Date().toISOString()
        };
        state.webhooks.push(webhook);
        broadcastAndAudit('WEBHOOK_CREATED', auth.actor, 'webhook', webhook.id, { url: webhook.url, events: webhook.events });
        persist();
        return sendJson(res, 201, {
          webhook: { id: webhook.id, name: webhook.name, url: webhook.url, events: webhook.events, active: webhook.active },
          secret
        });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        requireRoles(auth, ['admin', 'security_engineer']);
        const whId = decodeURIComponent(whRotateMatch[1]);
        const wh = (state.webhooks || []).find((w) => w.id === whId);
        if (!wh) throw httpError(404, 'WEBHOOK_NOT_FOUND', `Webhook not found: ${whId}`);
        const nextSecret = `vfwh_${crypto.randomBytes(20).toString('hex')}`;
        wh.secondarySecret = nextSecret;
        broadcastAndAudit('WEBHOOK_SECRET_ROTATED', auth.actor, 'webhook', wh.id, {});
        persist();
        return sendJson(res, 200, { webhookId: wh.id, secondarySecret: nextSecret });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requireRoles(auth, ['admin', 'security_engineer']);
        const delId = decodeURIComponent(whReplayMatch[1]);
        const original = (state.webhookDeliveries || []).find((d) => d.id === delId);
        if (!original) throw httpError(404, 'DELIVERY_NOT_FOUND', `Delivery not found: ${delId}`);
        const wh = (state.webhooks || []).find((w) => w.id === original.webhookId);
        if (!wh) throw httpError(404, 'WEBHOOK_NOT_FOUND', 'Webhook no longer exists');
        const replayed = await webhookEngine.deliverOne(wh, original.event, original.payload || {});
        state.webhookDeliveries.unshift(replayed);
        broadcastAndAudit('WEBHOOK_REPLAYED', auth.actor, 'webhook', wh.id, { originalDeliveryId: delId, replayId: replayed.id, ok: replayed.ok });
        persist();
        return sendJson(res, 200, { delivery: replayed });
      }

      // --- AUDIT CHAIN & EXPORTS ---
      if (method === 'GET' && pathname === '/api/audit/verify') {
        requireRoles(auth, ['admin', 'security_engineer', 'observer']);
        const verification = verifyAuditChain(state.auditLog || []);
        return sendJson(res, 200, verification);
      }

      if (method === 'GET' && pathname === '/api/audit') {
        requireRoles(auth, ['admin', 'security_engineer', 'observer']);
        return sendJson(res, 200, { auditLog: (state.auditLog || []).slice(-100).reverse() });
      }

      const csvMatch = pathname.match(/^\/api\/exports\/([a-z]+)\.csv$/);
      if (method === 'GET' && csvMatch) {
        requireRoles(auth, ['admin', 'security_engineer', 'observer']);
        const kind = csvMatch[1];
        const csv = exportCsv(state, kind);
        if (!csv) throw httpError(404, 'EXPORT_KIND_NOT_FOUND', `Unknown CSV export: ${kind}`);
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': `attachment; filename="vulnforge-${kind}.csv"`
        });
      }

      if (method === 'GET' && pathname === '/api/exports/evidence-pack.html') {
        requireRoles(auth, ['admin', 'security_engineer', 'observer']);
        return sendText(res, 200, exportEvidencePackHtml(state), 'text/html; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/exports/forensic-bundle.json') {
        requireRoles(auth, ['admin', 'security_engineer', 'observer']);
        return sendJson(res, 200, exportForensicBundle(state));
      }

      return sendJson(res, 404, { error: 'ROUTE_NOT_FOUND', path: pathname });
    } catch (err) {
      const status = Number(err.statusCode) || 500;
      const code = err.code || 'INTERNAL_ERROR';
      return sendJson(res, status, { error: code, message: err.message });
    }
  });

  return {
    server,
    state,
    store,
    sseHub,
    listen(port = 0, host = '127.0.0.1') {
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
  const port = Number(process.env.PORT || 3838);
  const host = process.env.HOST || '127.0.0.1';
  const dataFile = process.env.VULNFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'vulnforge-state.json');
  const instance = createServer({ dataFile });
  instance.listen(port, host).then(({ url }) => {
    console.log(`[VulnForge] Listening on ${url}`);
    if (instance.state.bootstrapRawKeys) {
      console.log(`[VulnForge] Admin Key Prefix: ${instance.state.bootstrapRawKeys.admin.slice(0, 15)}...`);
    }
  });
}

module.exports = { createServer };
