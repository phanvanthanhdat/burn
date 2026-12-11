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
  verifyPin,
  generateApiKey,
  verifyToken,
  verifyEd25519Certificate,
  assertSafeWebhookUrl,
  appendAudit,
  verifyAuditChain
} = require('./security');
const {
  PROHIBITED_PRACTICES,
  ANNEX_III_DOMAINS,
  LIMITED_RISK_TRIGGERS,
  classifyAiSystem
} = require('./classifier-engine');
const {
  storeEvidenceRecord,
  sanitizeEvidenceSummary,
  decryptEvidenceRecord,
  rotateVaultKey
} = require('./evidence-vault');
const {
  registerAiSystem,
  updateAiSystem,
  createFria,
  approveFria,
  issueConformityDeclaration,
  registerShadowAiTool,
  decideShadowAiTool,
  reportAiIncident,
  updateAiIncident,
  evaluateDeployGate,
  runGovernanceSweep,
  mintTransparencyPortal,
  revokePortalToken,
  buildZeroLeakagePortalView,
  rotateEd25519Key
} = require('./governance-engine');
const { computeCompliancePosture, issuePostureCertificate } = require('./compliance-engine');
const {
  exportSystemsCsv,
  exportFriasCsv,
  exportShadowAiCsv,
  exportAuditCsv,
  buildIso42001SoaJson,
  renderA4DossierHtml
} = require('./exporters');
const { createInitialState, DEFAULT_KEYS } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB

const STATIC_MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

const STRICT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

function setSecurityHeaders(res, isHtml = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (isHtml) {
    res.setHeader('Content-Security-Policy', STRICT_CSP);
  }
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  setSecurityHeaders(res, false);
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function sendText(res, statusCode, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  setSecurityHeaders(res, contentType.startsWith('text/html'));
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(text);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        const err = new Error('Payload too large');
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
        const parsed = JSON.parse(raw);
        resolve(sanitizeObject(parsed));
      } catch {
        const err = new Error('Invalid JSON payload');
        err.statusCode = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function extractApiKey(req, urlObj) {
  const headerKey = req.headers['x-api-key'];
  if (headerKey) return String(headerKey).trim();
  const auth = req.headers.authorization;
  if (auth && /^bearer\s+/i.test(auth)) {
    return auth.replace(/^bearer\s+/i, '').trim();
  }
  const qKey = urlObj.searchParams.get('apiKey');
  if (qKey) return String(qKey).trim();
  return '';
}

function authenticate(state, req, urlObj) {
  const rawKey = extractApiKey(req, urlObj);
  if (!rawKey) return null;
  const hash = sha256Hex(rawKey);
  const matched = (state.apiKeys || []).find((k) => k.active && k.hash === hash);
  if (!matched) return null;
  return {
    keyId: matched.id,
    role: matched.role,
    label: matched.label,
    actor: req.headers['x-actor-email'] ? String(req.headers['x-actor-email']).trim() : `${matched.role}@aigovforge.local`
  };
}

function requireRole(auth, allowedRoles) {
  if (!auth) {
    const err = new Error('Authentication required. Provide X-API-Key or Bearer token.');
    err.statusCode = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  if (allowedRoles && !allowedRoles.includes(auth.role)) {
    const err = new Error(`Forbidden: role "${auth.role}" lacks required permission`);
    err.statusCode = 403;
    err.code = 'FORBIDDEN';
    throw err;
  }
}

function buildPublicJwks(state) {
  const keys = (state.keys && state.keys.ed25519 ? state.keys.ed25519 : []).map((k) => ({
    kid: k.kid,
    kty: k.kty || 'OKP',
    crv: k.crv || 'Ed25519',
    alg: k.alg || 'EdDSA',
    use: 'sig',
    x: k.x
  }));
  return { keys };
}

function renderPrometheusMetrics(state, reqCount) {
  const posture = computeCompliancePosture(state);
  const c = posture.counts;
  const lines = [
    '# HELP aigovforge_readiness_score Overall EU AI Act & ISO 42001 readiness score (0-100)',
    '# TYPE aigovforge_readiness_score gauge',
    `aigovforge_readiness_score ${posture.readinessScore}`,
    '# HELP aigovforge_systems_total Total active AI systems by EU AI Act risk tier',
    '# TYPE aigovforge_systems_total gauge',
    `aigovforge_systems_total{tier="HIGH_RISK"} ${c.highRisk}`,
    `aigovforge_systems_total{tier="LIMITED_RISK"} ${c.limitedRisk}`,
    `aigovforge_systems_total{tier="MINIMAL_RISK"} ${c.minimalRisk}`,
    `aigovforge_systems_total{tier="PROHIBITED_BLOCKED"} ${c.prohibitedBlocked}`,
    '# HELP aigovforge_conformity_approved_total High-Risk systems with valid AIGF1 conformity declarations',
    '# TYPE aigovforge_conformity_approved_total gauge',
    `aigovforge_conformity_approved_total ${c.approvedConformity}`,
    '# HELP aigovforge_frias_approved_total Approved Art. 27 FRIAs with AIFR1 certificates',
    '# TYPE aigovforge_frias_approved_total gauge',
    `aigovforge_frias_approved_total ${c.approvedFrias}`,
    '# HELP aigovforge_shadow_ai_pending_total Unreviewed Shadow-AI tools',
    '# TYPE aigovforge_shadow_ai_pending_total gauge',
    `aigovforge_shadow_ai_pending_total ${c.shadowAiPending}`,
    '# HELP aigovforge_incidents_open_total Open Art. 73 AI safety incidents',
    '# TYPE aigovforge_incidents_open_total gauge',
    `aigovforge_incidents_open_total ${c.openIncidents}`,
    '# HELP aigovforge_audit_entries_total Total tamper-evident audit chain entries',
    '# TYPE aigovforge_audit_entries_total counter',
    `aigovforge_audit_entries_total ${(state.auditLog || []).length}`,
    '# HELP aigovforge_http_requests_total Total HTTP API requests served',
    '# TYPE aigovforge_http_requests_total counter',
    `aigovforge_http_requests_total ${reqCount}`
  ];
  return `${lines.join('\n')}\n`;
}

function serveStaticFile(res, relPath) {
  const safePath = path.normalize(relPath).replace(/^(\.\.[/\\])+/, '');
  const fullPath = path.join(PUBLIC_DIR, safePath);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
    return false;
  }
  const ext = path.extname(fullPath).toLowerCase();
  const mime = STATIC_MIME[ext] || 'application/octet-stream';
  const content = fs.readFileSync(fullPath);
  setSecurityHeaders(res, ext === '.html');
  res.writeHead(200, {
    'Content-Type': mime,
    'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=300'
  });
  res.end(content);
  return true;
}

function createServer(options = {}) {
  const dataFile = options.dataFile === null ? null : (options.dataFile || path.join(__dirname, '..', 'data', 'aigovforge.json'));
  const store = new AtomicJsonStore(dataFile, () =>
    createInitialState({
      seed: options.seed !== false,
      workspaceName: options.workspaceName
    })
  );
  const state = store.load();
  const sseHub = new SseHub();
  const webhookEngine = new WebhookEngine({
    allowLoopback: Boolean(options.allowLoopbackWebhooks),
    timeoutMs: options.webhookTimeoutMs || 4000
  });

  let httpRequestCount = 0;

  async function emitEvent(eventType, data) {
    sseHub.broadcast(eventType, data);
    try {
      const deliveries = await webhookEngine.dispatch(state, eventType, data);
      if (deliveries.length > 0) {
        store.save();
      }
    } catch {
      // keep main request resilient if webhook delivery fails
    }
  }

  const server = http.createServer(async (req, res) => {
    httpRequestCount += 1;
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();

    // CORS preflight for widget & SDK
    if (method === 'OPTIONS') {
      setSecurityHeaders(res, false);
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key, X-Actor-Email, X-Portal-Token, X-Portal-Pin'
      });
      res.end();
      return;
    }

    try {
      // Static routes
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        if (serveStaticFile(res, 'index.html')) return;
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        if (serveStaticFile(res, 'portal.html')) return;
      }
      if (method === 'GET' && ['/styles.css', '/app.js', '/portal.js', '/widget.js'].includes(pathname)) {
        if (pathname === '/widget.js') {
          res.setHeader('Access-Control-Allow-Origin', '*');
        }
        if (serveStaticFile(res, pathname.slice(1))) return;
      }

      // Public endpoints
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          service: 'aigovforge',
          version: '1.0.0',
          uptimeSec: Math.round(process.uptime()),
          timestamp: new Date().toISOString()
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, buildPublicJwks(state), { 'Access-Control-Allow-Origin': '*' });
      }

      if (method === 'GET' && pathname === '/api/public/summary') {
        const posture = computeCompliancePosture(state);
        const publishedCount = (state.aiSystems || []).filter(
          (s) => s.status === 'APPROVED' && s.publishInPortal && s.classification.riskTier !== 'PROHIBITED'
        ).length;
        return sendJson(
          res,
          200,
          {
            workspaceName: state.workspace.name,
            readinessScore: posture.readinessScore,
            grade: posture.grade,
            frameworks: posture.frameworks,
            publishedSystemsCount: publishedCount,
            approvedConformityCount: posture.counts.approvedConformity,
            prohibitedBlockedCount: posture.counts.prohibitedBlocked,
            updatedAt: posture.generatedAt
          },
          { 'Access-Control-Allow-Origin': '*' }
        );
      }

      // Public Customer AI Transparency Portal API (Zero-Leakage)
      if (method === 'GET' && pathname === '/api/portal/view') {
        const token = String(req.headers['x-portal-token'] || urlObj.searchParams.get('token') || '').trim();
        const verified = verifyToken(token, state.keys.portalSecret, state.revokedJtis || [], 'AITP1');
        if (!verified.valid) {
          return sendJson(res, 401, { error: verified.error, code: verified.code });
        }
        const rec = (state.portalTokens || []).find((p) => p.jti === verified.payload.jti);
        if (!rec || rec.revokedAt) {
          return sendJson(res, 401, { error: 'Portal link has been revoked', code: 'TOKEN_REVOKED' });
        }
        if (rec.pinProtected) {
          const pin = String(req.headers['x-portal-pin'] || urlObj.searchParams.get('pin') || '').trim();
          if (!pin) {
            return sendJson(res, 200, {
              locked: true,
              pinProtected: true,
              customerName: rec.customerName,
              workspaceName: state.workspace.name
            });
          }
          if (!verifyPin(pin, rec.pinHash)) {
            return sendJson(res, 403, { error: 'Invalid portal PIN', code: 'INVALID_PIN', locked: true, pinProtected: true });
          }
        }
        const posture = computeCompliancePosture(state);
        const view = buildZeroLeakagePortalView(state, verified.payload, posture);
        return sendJson(res, 200, { locked: false, pinProtected: rec.pinProtected, ...view });
      }

      if (method === 'POST' && pathname === '/api/portal/verify-certificate') {
        const body = await readJsonBody(req);
        const result = verifyEd25519Certificate(body.certificate, state.keys.ed25519, body.expectedTyp || null);
        return sendJson(res, 200, result);
      }

      // Authenticated routes below
      const auth = authenticate(state, req, urlObj);
      const ALL_ROLES = ['admin', 'ai_officer', 'legal', 'ml_lead', 'auditor', 'observer'];
      const WRITE_ML_ROLES = ['admin', 'ai_officer', 'legal', 'ml_lead'];
      const APPROVER_ROLES = ['admin', 'ai_officer', 'legal'];
      const EXPORT_ROLES = ['admin', 'ai_officer', 'legal', 'ml_lead', 'auditor'];
      const DECRYPT_ROLES = ['admin', 'ai_officer', 'legal', 'auditor'];
      const ADMIN_ROLES = ['admin'];

      if (method === 'GET' && pathname === '/metrics') {
        requireRole(auth, ALL_ROLES);
        return sendText(res, 200, renderPrometheusMetrics(state, httpRequestCount), 'text/plain; version=0.0.4; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/events') {
        requireRole(auth, ALL_ROLES);
        return sseHub.subscribe(res);
      }

      if (method === 'GET' && pathname === '/api/summary') {
        requireRole(auth, ALL_ROLES);
        const posture = computeCompliancePosture(state);
        const auditStatus = verifyAuditChain(state.auditLog || []);
        return sendJson(res, 200, {
          workspace: state.workspace,
          role: auth.role,
          actor: auth.actor,
          posture,
          auditIntegrity: auditStatus,
          latestPostureSnapshot: state.postureSnapshots[0] || null,
          latestSweep: state.sweepHistory[0] || null,
          catalogs: {
            prohibitedPractices: Object.values(PROHIBITED_PRACTICES),
            annexIIIDomains: Object.values(ANNEX_III_DOMAINS),
            limitedRiskTriggers: Object.values(LIMITED_RISK_TRIGGERS)
          }
        });
      }

      // Standalone Deterministic Classifier Preview
      if (method === 'POST' && pathname === '/api/classify') {
        requireRole(auth, ALL_ROLES);
        const body = await readJsonBody(req);
        return sendJson(res, 200, classifyAiSystem(body));
      }

      // AI System Registry
      if (method === 'GET' && pathname === '/api/systems') {
        requireRole(auth, ALL_ROLES);
        const tierFilter = urlObj.searchParams.get('tier');
        const statusFilter = urlObj.searchParams.get('status');
        let list = state.aiSystems || [];
        if (tierFilter) {
          list = list.filter((s) => s.classification && s.classification.riskTier === tierFilter.toUpperCase());
        }
        if (statusFilter) {
          list = list.filter((s) => s.status === statusFilter.toUpperCase());
        }
        return sendJson(res, 200, { systems: list, total: list.length });
      }

      if (method === 'POST' && pathname === '/api/systems') {
        requireRole(auth, WRITE_ML_ROLES);
        const body = await readJsonBody(req);
        const sys = registerAiSystem(state, body, body.ownerEmail || auth.actor);
        store.save();
        await emitEvent('system.registered', { systemId: sys.id, name: sys.name, riskTier: sys.classification.riskTier });
        return sendJson(res, 201, { system: sys });
      }

      const sysMatch = pathname.match(/^\/api\/systems\/([^/]+)$/);
      if (sysMatch) {
        const sysId = decodeURIComponent(sysMatch[1]);
        if (method === 'GET') {
          requireRole(auth, ALL_ROLES);
          const sys = (state.aiSystems || []).find((s) => s.id === sysId || s.slug === sysId);
          if (!sys) return sendJson(res, 404, { error: 'AI system not found', code: 'SYSTEM_NOT_FOUND' });
          const frias = (state.frias || []).filter((f) => f.systemId === sys.id);
          const evidence = (state.evidenceVault || []).filter((e) => e.systemId === sys.id).map(sanitizeEvidenceSummary);
          const incidents = (state.incidents || []).filter((i) => i.systemId === sys.id);
          const gate = evaluateDeployGate(state, sys.id);
          return sendJson(res, 200, { system: sys, frias, evidence, incidents, deployGate: gate });
        }
        if (method === 'PATCH') {
          requireRole(auth, WRITE_ML_ROLES);
          const body = await readJsonBody(req);
          const sys = updateAiSystem(state, sysId, body, auth.actor);
          store.save();
          await emitEvent('system.updated', { systemId: sys.id, riskTier: sys.classification.riskTier, status: sys.status });
          return sendJson(res, 200, { system: sys });
        }
      }

      // Conformity Declaration (AIGF1)
      const confMatch = pathname.match(/^\/api\/systems\/([^/]+)\/conformity$/);
      if (confMatch && method === 'POST') {
        requireRole(auth, APPROVER_ROLES);
        const sysId = decodeURIComponent(confMatch[1]);
        const body = await readJsonBody(req);
        const result = issueConformityDeclaration(state, sysId, body, body.approver || auth.actor, auth.role);
        store.save();
        await emitEvent('conformity.issued', {
          systemId: result.systemId,
          certId: result.conformity.certId,
          fingerprint: result.conformity.fingerprint
        });
        return sendJson(res, 201, result);
      }

      // System Deploy Gate
      const gateGetMatch = pathname.match(/^\/api\/systems\/([^/]+)\/deploy-gate$/);
      if (gateGetMatch && method === 'GET') {
        requireRole(auth, ALL_ROLES);
        const sysId = decodeURIComponent(gateGetMatch[1]);
        const requireModelVersion = urlObj.searchParams.get('modelVersion') || undefined;
        const result = evaluateDeployGate(state, sysId, { requireModelVersion });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/deploy-gate') {
        requireRole(auth, ALL_ROLES);
        const body = await readJsonBody(req);
        const result = evaluateDeployGate(state, body.systemId, { requireModelVersion: body.modelVersion });
        return sendJson(res, 200, result);
      }

      // System Evidence Upload (AES-256-GCM + AIRT1)
      const evdSysMatch = pathname.match(/^\/api\/systems\/([^/]+)\/evidence$/);
      if (evdSysMatch && method === 'POST') {
        requireRole(auth, WRITE_ML_ROLES);
        const sysId = decodeURIComponent(evdSysMatch[1]);
        const body = await readJsonBody(req);
        const record = storeEvidenceRecord(state, sysId, body, body.evaluator || auth.actor);
        store.save();
        await emitEvent('redteam.recorded', {
          systemId: record.systemId,
          evidenceId: record.id,
          passed: record.evaluation ? record.evaluation.passed : true,
          overallSafetyScore: record.evaluation ? record.evaluation.overallSafetyScore : null
        });
        return sendJson(res, 201, { evidence: record });
      }

      if (method === 'GET' && pathname === '/api/evidence') {
        requireRole(auth, ALL_ROLES);
        const systemId = urlObj.searchParams.get('systemId');
        let list = (state.evidenceVault || []).map(sanitizeEvidenceSummary);
        if (systemId) list = list.filter((e) => e.systemId === systemId);
        return sendJson(res, 200, { evidence: list, total: list.length });
      }

      const evdDecryptMatch = pathname.match(/^\/api\/evidence\/([^/]+)\/decrypt$/);
      if (evdDecryptMatch && method === 'POST') {
        requireRole(auth, DECRYPT_ROLES);
        const evdId = decodeURIComponent(evdDecryptMatch[1]);
        const body = await readJsonBody(req);
        const decrypted = decryptEvidenceRecord(state, evdId, auth.actor, body.reason || 'audit_inspection');
        store.save();
        return sendJson(res, 200, { evidence: decrypted });
      }

      // FRIA (EU AI Act Art. 27)
      if (method === 'GET' && pathname === '/api/frias') {
        requireRole(auth, ALL_ROLES);
        const systemId = urlObj.searchParams.get('systemId');
        let list = state.frias || [];
        if (systemId) list = list.filter((f) => f.systemId === systemId);
        return sendJson(res, 200, { frias: list, total: list.length });
      }

      if (method === 'POST' && pathname === '/api/frias') {
        requireRole(auth, WRITE_ML_ROLES);
        const body = await readJsonBody(req);
        const fria = createFria(state, body, body.preparedBy || auth.actor);
        store.save();
        await emitEvent('fria.submitted', { friaId: fria.id, systemId: fria.systemId, residualRightsScore: fria.residualRightsScore });
        return sendJson(res, 201, { fria });
      }

      const friaApproveMatch = pathname.match(/^\/api\/frias\/([^/]+)\/approve$/);
      if (friaApproveMatch && method === 'POST') {
        requireRole(auth, APPROVER_ROLES);
        const friaId = decodeURIComponent(friaApproveMatch[1]);
        const body = await readJsonBody(req);
        const fria = approveFria(state, friaId, body, body.approver || auth.actor, auth.role);
        store.save();
        await emitEvent('fria.decided', {
          friaId: fria.id,
          systemId: fria.systemId,
          status: fria.status,
          fingerprint: fria.certificateFingerprint
        });
        return sendJson(res, 200, { fria });
      }

      // Shadow-AI Discovery & Intake Approval
      if (method === 'GET' && pathname === '/api/shadow-ai') {
        requireRole(auth, ALL_ROLES);
        return sendJson(res, 200, { tools: state.shadowAiTools || [], total: (state.shadowAiTools || []).length });
      }

      if (method === 'POST' && pathname === '/api/shadow-ai') {
        requireRole(auth, WRITE_ML_ROLES);
        const body = await readJsonBody(req);
        const tool = registerShadowAiTool(state, body, body.discoveredBy || auth.actor);
        store.save();
        await emitEvent('shadow.discovered', { toolId: tool.id, toolName: tool.toolName, riskLevel: tool.riskLevel });
        return sendJson(res, 201, { tool });
      }

      const shadowDecideMatch = pathname.match(/^\/api\/shadow-ai\/([^/]+)\/decide$/);
      if (shadowDecideMatch && method === 'POST') {
        requireRole(auth, APPROVER_ROLES);
        const toolId = decodeURIComponent(shadowDecideMatch[1]);
        const body = await readJsonBody(req);
        const tool = decideShadowAiTool(state, toolId, body, body.reviewer || auth.actor);
        store.save();
        await emitEvent('shadow.decided', { toolId: tool.id, toolName: tool.toolName, status: tool.status });
        return sendJson(res, 200, { tool });
      }

      // Art. 73 Post-Market AI Safety Incidents
      if (method === 'GET' && pathname === '/api/incidents') {
        requireRole(auth, ALL_ROLES);
        return sendJson(res, 200, { incidents: state.incidents || [], total: (state.incidents || []).length });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        requireRole(auth, WRITE_ML_ROLES);
        const body = await readJsonBody(req);
        const incident = reportAiIncident(state, body, auth.actor);
        store.save();
        await emitEvent('incident.reported', {
          incidentId: incident.id,
          systemId: incident.systemId,
          severity: incident.severity,
          reportingDeadlineAt: incident.reportingDeadlineAt
        });
        return sendJson(res, 201, { incident });
      }

      const incMatch = pathname.match(/^\/api\/incidents\/([^/]+)$/);
      if (incMatch && method === 'PATCH') {
        requireRole(auth, APPROVER_ROLES);
        const incId = decodeURIComponent(incMatch[1]);
        const body = await readJsonBody(req);
        const incident = updateAiIncident(state, incId, body, auth.actor);
        store.save();
        await emitEvent('incident.updated', { incidentId: incident.id, status: incident.status });
        return sendJson(res, 200, { incident });
      }

      // Compliance Posture, Snapshot & Sweep
      if (method === 'GET' && pathname === '/api/compliance') {
        requireRole(auth, ALL_ROLES);
        return sendJson(res, 200, {
          posture: computeCompliancePosture(state),
          snapshots: state.postureSnapshots || []
        });
      }

      if (method === 'POST' && pathname === '/api/compliance/snapshot') {
        requireRole(auth, APPROVER_ROLES);
        const snapshot = issuePostureCertificate(state, auth.actor);
        store.save();
        await emitEvent('posture.snapshot', {
          certId: snapshot.id,
          readinessScore: snapshot.readinessScore,
          grade: snapshot.grade
        });
        return sendJson(res, 201, snapshot);
      }

      if (method === 'POST' && pathname === '/api/sweep') {
        requireRole(auth, APPROVER_ROLES);
        const body = await readJsonBody(req);
        const nowMs = body.simulateNow ? Date.parse(body.simulateNow) : Date.now();
        const run = runGovernanceSweep(state, auth.actor, Number.isFinite(nowMs) ? nowMs : Date.now());
        store.save();
        await emitEvent('sweep.completed', {
          sweepId: run.id,
          emittedCount: run.emittedCount,
          suppressedCount: run.suppressedCount
        });
        return sendJson(res, 200, run);
      }

      // Certificate Verification
      if (method === 'POST' && pathname === '/api/certificates/verify') {
        requireRole(auth, ALL_ROLES);
        const body = await readJsonBody(req);
        const result = verifyEd25519Certificate(body.certificate, state.keys.ed25519, body.expectedTyp || null);
        return sendJson(res, 200, result);
      }

      // Customer Transparency Portals
      if (method === 'GET' && pathname === '/api/portals') {
        requireRole(auth, ALL_ROLES);
        const portals = (state.portalTokens || []).map((p) => ({
          jti: p.jti,
          customerName: p.customerName,
          recipientEmail: p.recipientEmail,
          systemIds: p.systemIds,
          pinProtected: p.pinProtected,
          createdBy: p.createdBy,
          createdAt: p.createdAt,
          expiresAt: p.expiresAt,
          revokedAt: p.revokedAt,
          active: !p.revokedAt && Date.parse(p.expiresAt) > Date.now()
        }));
        return sendJson(res, 200, { portals, total: portals.length });
      }

      if (method === 'POST' && pathname === '/api/portals') {
        requireRole(auth, APPROVER_ROLES);
        const body = await readJsonBody(req);
        const portal = mintTransparencyPortal(state, body, auth.actor);
        store.save();
        return sendJson(res, 201, portal);
      }

      const portalRevokeMatch = pathname.match(/^\/api\/portals\/([^/]+)\/revoke$/);
      if (portalRevokeMatch && method === 'POST') {
        requireRole(auth, APPROVER_ROLES);
        const jti = decodeURIComponent(portalRevokeMatch[1]);
        const result = revokePortalToken(state, jti, auth.actor);
        store.save();
        return sendJson(res, 200, result);
      }

      // Keys Management & Rotation
      if (method === 'GET' && pathname === '/api/keys') {
        requireRole(auth, EXPORT_ROLES);
        return sendJson(res, 200, {
          ed25519: (state.keys.ed25519 || []).map((k, idx) => ({
            kid: k.kid,
            alg: k.alg,
            crv: k.crv,
            active: idx === 0,
            createdAt: k.createdAt
          })),
          vault: (state.keys.vault || []).map((k, idx) => ({
            kid: k.kid,
            alg: 'AES-256-GCM',
            active: idx === 0,
            createdAt: k.createdAt
          })),
          apiKeys: (state.apiKeys || []).map((k) => ({
            id: k.id,
            label: k.label,
            role: k.role,
            prefix: k.prefix,
            active: k.active,
            createdAt: k.createdAt
          }))
        });
      }

      if (method === 'POST' && pathname === '/api/keys/rotate-ed25519') {
        requireRole(auth, ADMIN_ROLES);
        const result = rotateEd25519Key(state, auth.actor);
        store.save();
        await emitEvent('key.ed25519_rotated', { activeKid: result.activeKid });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/keys/rotate-vault') {
        requireRole(auth, ADMIN_ROLES);
        const result = rotateVaultKey(state, auth.actor);
        store.save();
        await emitEvent('key.vault_rotated', { activeKid: result.activeKid, rewrappedCount: result.rewrappedCount });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/api-keys') {
        requireRole(auth, ADMIN_ROLES);
        const body = await readJsonBody(req);
        const role = String(body.role || 'observer').trim();
        const generated = generateApiKey(role);
        const rec = {
          id: randomId('key'),
          label: String(body.label || `${role} key`).trim(),
          role: generated.role,
          prefix: generated.prefix,
          hash: generated.hash,
          active: true,
          createdAt: new Date().toISOString()
        };
        state.apiKeys.unshift(rec);
        appendAudit(state, 'API_KEY_CREATED', auth.actor, 'api_key', rec.id, { role: rec.role, prefix: rec.prefix });
        store.save();
        return sendJson(res, 201, {
          id: rec.id,
          label: rec.label,
          role: rec.role,
          prefix: rec.prefix,
          apiKey: generated.raw
        });
      }

      // Webhooks (SSRF Guarded + Dual-Secret Rotation)
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireRole(auth, ALL_ROLES);
        const list = (state.webhooks || []).map((w) => ({
          id: w.id,
          url: w.url,
          events: w.events,
          active: w.active,
          hasSecondarySecret: Boolean(w.secondarySecret),
          secondaryExpiresAt: w.secondaryExpiresAt || null,
          lastDeliveryAt: w.lastDeliveryAt || null,
          lastStatus: w.lastStatus || null,
          createdAt: w.createdAt
        }));
        return sendJson(res, 200, {
          webhooks: list,
          deliveries: (state.webhookDeliveries || []).slice(0, 30)
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requireRole(auth, APPROVER_ROLES);
        const body = await readJsonBody(req);
        const safeUrl = assertSafeWebhookUrl(body.url, { allowLoopback: Boolean(options.allowLoopbackWebhooks) });
        const secret = body.secret ? String(body.secret) : `whsec_${crypto.randomBytes(24).toString('hex')}`;
        const wh = {
          id: randomId('whk'),
          url: safeUrl,
          events: Array.isArray(body.events) && body.events.length > 0 ? body.events : ['*'],
          secret,
          secondarySecret: null,
          secondaryExpiresAt: null,
          active: true,
          lastDeliveryAt: null,
          lastStatus: null,
          createdAt: new Date().toISOString()
        };
        if (!Array.isArray(state.webhooks)) state.webhooks = [];
        state.webhooks.unshift(wh);
        appendAudit(state, 'WEBHOOK_REGISTERED', auth.actor, 'webhook', wh.id, { url: safeUrl, events: wh.events });
        store.save();
        return sendJson(res, 201, {
          id: wh.id,
          url: wh.url,
          events: wh.events,
          secret: wh.secret,
          active: wh.active
        });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (whRotateMatch && method === 'POST') {
        requireRole(auth, APPROVER_ROLES);
        const whId = decodeURIComponent(whRotateMatch[1]);
        const wh = (state.webhooks || []).find((w) => w.id === whId);
        if (!wh) return sendJson(res, 404, { error: 'Webhook not found', code: 'WEBHOOK_NOT_FOUND' });
        const body = await readJsonBody(req);
        const graceHours = Math.max(1, Math.min(168, Number(body.graceHours) || 24));
        const nextSecret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
        wh.secondarySecret = wh.secret;
        wh.secondaryExpiresAt = new Date(Date.now() + graceHours * 3600 * 1000).toISOString();
        wh.secret = nextSecret;
        appendAudit(state, 'WEBHOOK_SECRET_ROTATED', auth.actor, 'webhook', wh.id, { graceHours });
        store.save();
        return sendJson(res, 200, {
          id: wh.id,
          secret: wh.secret,
          secondaryExpiresAt: wh.secondaryExpiresAt
        });
      }

      const whTestMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/test$/);
      if (whTestMatch && method === 'POST') {
        requireRole(auth, APPROVER_ROLES);
        const whId = decodeURIComponent(whTestMatch[1]);
        const wh = (state.webhooks || []).find((w) => w.id === whId);
        if (!wh) return sendJson(res, 404, { error: 'Webhook not found', code: 'WEBHOOK_NOT_FOUND' });
        const delivery = await webhookEngine.deliverOne(wh, 'aigovforge.ping', {
          workspace: state.workspace.name,
          webhookId: wh.id,
          actor: auth.actor
        });
        state.webhookDeliveries.unshift(delivery);
        wh.lastDeliveryAt = delivery.createdAt;
        wh.lastStatus = delivery.ok ? 'DELIVERED' : 'FAILED';
        store.save();
        return sendJson(res, 200, { delivery });
      }

      const whDelMatch = pathname.match(/^\/api\/webhooks\/([^/]+)$/);
      if (whDelMatch && method === 'DELETE') {
        requireRole(auth, APPROVER_ROLES);
        const whId = decodeURIComponent(whDelMatch[1]);
        const before = (state.webhooks || []).length;
        state.webhooks = (state.webhooks || []).filter((w) => w.id !== whId);
        if (state.webhooks.length === before) return sendJson(res, 404, { error: 'Webhook not found' });
        appendAudit(state, 'WEBHOOK_DELETED', auth.actor, 'webhook', whId, {});
        store.save();
        return sendJson(res, 200, { deleted: true, id: whId });
      }

      // Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        requireRole(auth, ALL_ROLES);
        const limit = Math.max(1, Math.min(200, Number(urlObj.searchParams.get('limit')) || 100));
        const entries = (state.auditLog || []).slice(-limit).reverse();
        return sendJson(res, 200, {
          entries,
          total: (state.auditLog || []).length,
          integrity: verifyAuditChain(state.auditLog || [])
        });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        requireRole(auth, ALL_ROLES);
        return sendJson(res, 200, verifyAuditChain(state.auditLog || []));
      }

      // Exports & Printable A4 Dossiers
      if (method === 'GET' && pathname === '/api/exports/systems.csv') {
        requireRole(auth, EXPORT_ROLES);
        return sendText(res, 200, exportSystemsCsv(state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="aigovforge-systems.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/frias.csv') {
        requireRole(auth, EXPORT_ROLES);
        return sendText(res, 200, exportFriasCsv(state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="aigovforge-frias.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/shadow-ai.csv') {
        requireRole(auth, EXPORT_ROLES);
        return sendText(res, 200, exportShadowAiCsv(state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="aigovforge-shadow-ai.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        requireRole(auth, EXPORT_ROLES);
        return sendText(res, 200, exportAuditCsv(state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="aigovforge-audit.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/iso42001-soa.json') {
        requireRole(auth, EXPORT_ROLES);
        return sendJson(res, 200, buildIso42001SoaJson(state), {
          'Content-Disposition': 'attachment; filename="aigovforge-iso42001-soa.json"'
        });
      }

      if (method === 'GET' && pathname === '/api/dossier') {
        requireRole(auth, EXPORT_ROLES);
        const html = renderA4DossierHtml(state, urlObj.searchParams.get('systemId') || null);
        return sendText(res, 200, html, 'text/html; charset=utf-8');
      }

      const sysDossierMatch = pathname.match(/^\/api\/systems\/([^/]+)\/dossier$/);
      if (sysDossierMatch && method === 'GET') {
        requireRole(auth, EXPORT_ROLES);
        const sysId = decodeURIComponent(sysDossierMatch[1]);
        const sys = (state.aiSystems || []).find((s) => s.id === sysId);
        if (!sys) return sendJson(res, 404, { error: 'AI system not found', code: 'SYSTEM_NOT_FOUND' });
        return sendText(res, 200, renderA4DossierHtml(state, sys.id), 'text/html; charset=utf-8');
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.statusCode || (String(err.message || '').startsWith('SSRF_BLOCKED') ? 400 : 500);
      const code = err.code || (String(err.message || '').startsWith('SSRF_BLOCKED') ? 'SSRF_BLOCKED' : 'INTERNAL_ERROR');
      return sendJson(res, status, {
        error: err.message || 'Internal server error',
        code,
        ...(err.details ? { details: err.details } : {})
      });
    }
  });

  return {
    server,
    state,
    store,
    sseHub,
    defaultKeys: DEFAULT_KEYS,
    close() {
      sseHub.closeAll();
      return new Promise((resolve) => server.close(() => resolve()));
    }
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4242);
  const host = process.env.HOST || '127.0.0.1';
  const app = createServer({
    dataFile: process.env.AIGOVFORGE_DATA || path.join(__dirname, '..', 'data', 'aigovforge.json'),
    allowLoopbackWebhooks: process.env.AIGOVFORGE_ALLOW_LOOPBACK_WEBHOOKS === 'true'
  });
  app.server.listen(port, host, () => {
    console.log(`AIGovForge running at http://${host}:${port}`);
    console.log(`Demo Admin Key: ${DEFAULT_KEYS.admin}`);
  });
}

module.exports = {
  createServer,
  DEFAULT_KEYS,
  STRICT_CSP
};
