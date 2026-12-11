'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const {
  getJwks,
  rotateSigningKeys,
  verifyPortalToken,
  hasPrototypePollutionKeys,
  sanitizeObject,
  appendAudit,
  verifyAuditChain,
  actorLabel,
} = require('./security');
const { validateRegistryIdentifier } = require('./registry-engine');
const { upsertUboNode, addUboEdge, evaluateUboGraph } = require('./ubo-engine');
const {
  createApplication,
  attachDocument,
  verifyDocument,
  assessApplication,
  approveApplication,
  rejectApplication,
  triggerPkycEvent,
} = require('./application-engine');
const {
  requestRiskWaiver,
  approveRiskWaiver,
  evaluateKybGate,
  createPortalInvite,
  sanitizePortalInvite,
  unlockPortalInvite,
  revokePortalJti,
  buildCounterpartyPortalView,
  issuePostureCertificate,
} = require('./governance-engine');
const { scanPeriodicRadar, runRadarSweep } = require('./radar-engine');
const {
  storeArtifact,
  decryptArtifact,
  rotateKek,
  setLegalHold,
  shredArtifact,
  listArtifacts,
} = require('./vault-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  dispatchWebhookEvent,
  replayDelivery,
} = require('./webhook-engine');
const {
  exportApplicationsCsv,
  exportUboRegistryCsv,
  exportRadarCsv,
  exportAuditCsv,
  renderRegulatoryExaminationPackHtml,
} = require('./exporters');
const { createInitialState } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 1024 * 1024; // 1 MB

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function applySecurityHeaders(res) {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
}

function sendJson(res, statusCode, payload) {
  applySecurityHeaders(res);
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendBuffer(res, statusCode, buf, contentType, extraHeaders = {}) {
  applySecurityHeaders(res);
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(buf);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        const err = new Error('Request payload exceeds 1MB limit.');
        err.status = 413;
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
      if (hasPrototypePollutionKeys(raw)) {
        const err = new Error('Forbidden prototype pollution keys detected in JSON payload.');
        err.status = 400;
        err.code = 'PROTOTYPE_POLLUTION_BLOCKED';
        return reject(err);
      }
      try {
        const parsed = JSON.parse(raw);
        resolve(sanitizeObject(parsed));
      } catch {
        const err = new Error('Malformed JSON request body.');
        err.status = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, filePath) {
  if (!fs.existsSync(filePath)) {
    return sendJson(res, 404, { code: 'NOT_FOUND', error: 'Static asset not found.' });
  }
  const ext = path.extname(filePath).toLowerCase();
  const contentType = MIME_TYPES[ext] || 'application/octet-stream';
  const buf = fs.readFileSync(filePath);
  applySecurityHeaders(res);
  res.writeHead(200, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    'Cache-Control': 'no-cache',
  });
  res.end(buf);
}

function createKybForgeServer(options = {}) {
  const dataFile = options.dataFile || null;
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);
  const store = new AtomicStore(dataFile);
  let state = store.load();
  if (!state) {
    state = createInitialState();
    store.save(state);
  }
  const sseHub = new SseHub();

  function persist() {
    store.save(state);
  }

  function authenticate(req, urlObj) {
    const headerKey = req.headers['x-api-key'];
    const authHeader = req.headers.authorization || '';
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const queryKey = urlObj.searchParams.get('apiKey') || '';
    const provided = String(headerKey || bearer || queryKey || '').trim();
    if (!provided) return null;
    const found = state.apiKeys.find((k) => k.active && k.key === provided);
    return found || null;
  }

  function requireAuth(req, res, urlObj, allowedRoles = ['admin', 'reviewer', 'auditor']) {
    const actor = authenticate(req, urlObj);
    if (!actor) {
      sendJson(res, 401, { code: 'UNAUTHORIZED', error: 'Valid X-API-Key is required.' });
      return null;
    }
    if (!allowedRoles.includes(actor.role)) {
      sendJson(res, 403, {
        code: 'FORBIDDEN_ROLE',
        error: `Role '${actor.role}' is not permitted for this operation (requires ${allowedRoles.join(' or ')}).`,
      });
      return null;
    }
    return actor;
  }

  function requirePortalAuth(req, res) {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ')
      ? auth.slice(7).trim()
      : String(req.headers['x-portal-token'] || '').trim();
    const check = verifyPortalToken(state, token);
    if (!check.ok) {
      sendJson(res, check.status || 401, { code: check.code, error: `Counterparty portal token rejected: ${check.code}` });
      return null;
    }
    return check.payload;
  }

  function buildOverview() {
    const radar = scanPeriodicRadar(state);
    const gate = evaluateKybGate(state, {});
    const audit = verifyAuditChain(state);
    const byStatus = {};
    const byTier = { LOW: 0, MEDIUM: 0, HIGH: 0, PROHIBITED: 0 };
    for (const app of state.applications) {
      byStatus[app.status] = (byStatus[app.status] || 0) + 1;
      const tier = app.lastAssessment && app.lastAssessment.risk ? app.lastAssessment.risk.riskTier : 'MEDIUM';
      if (byTier[tier] !== undefined) byTier[tier] += 1;
    }
    return {
      product: 'KYBForge',
      version: state.version,
      totals: {
        applications: state.applications.length,
        approved: byStatus.APPROVED || 0,
        inReview: byStatus.IN_REVIEW || 0,
        eddRequired: byStatus.EDD_REQUIRED || 0,
        prohibitedHold: byStatus.PROHIBITED_HOLD || 0,
        rejected: byStatus.REJECTED || 0,
        uboNodes: state.uboNodes.length,
        uboEdges: state.uboEdges.length,
        vaultArtifacts: state.vault ? state.vault.artifacts.length : 0,
        activeWaivers: state.waivers.filter((w) => w.status === 'APPROVED' && Date.parse(w.expiresAt) > Date.now()).length,
        certificates: state.certificates.length,
      },
      byStatus,
      byTier,
      radarSummary: radar.summary,
      workspaceGate: gate,
      auditIntegrity: audit,
      seededDemoPortalInviteId: state.seededDemoPortalInviteId || null,
    };
  }

  async function notifyEvent(eventType, payload) {
    sseHub.broadcast(eventType, payload);
    await dispatchWebhookEvent(state, eventType, payload, { allowLocalhost: allowLocalhostWebhooks });
    persist();
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // Static UI & Public Endpoints
      if (method === 'GET' && pathname === '/') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'index.html'));
      }
      if (method === 'GET' && pathname === '/portal') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'portal.html'));
      }
      if (method === 'GET' && /^\/(app\.js|portal\.js|widget\.js|styles\.css)$/.test(pathname)) {
        return serveStaticFile(res, path.join(PUBLIC_DIR, pathname.slice(1)));
      }

      if (method === 'GET' && pathname === '/health') {
        const audit = verifyAuditChain(state);
        return sendJson(res, 200, {
          status: 'ok',
          product: 'KYBForge',
          version: state.version,
          applications: state.applications.length,
          auditChainValid: audit.valid,
          auditEntries: audit.total,
          activeSigningKid: (getJwks(state).keys[0] || {}).kid || null,
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(state));
      }

      if (method === 'GET' && pathname === '/api/public/trust-summary') {
        const audit = verifyAuditChain(state);
        const approved = state.applications.filter((a) => a.status === 'APPROVED').length;
        return sendJson(res, 200, {
          product: 'KYBForge',
          framework: 'FinCEN CDD / EU AMLD6 / BSA KYB',
          verifiedBusinesses: approved,
          auditChainValid: audit.valid,
          ed25519Verified: true,
          updatedAt: new Date().toISOString(),
        });
      }

      // Live SSE Events (Auth required)
      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return;
        return sseHub.subscribe(req, res);
      }

      // Overview
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return;
        return sendJson(res, 200, buildOverview());
      }

      // Registry Identifier Validator
      if (method === 'POST' && pathname === '/api/registry/validate') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return;
        const body = await readJsonBody(req);
        const result = validateRegistryIdentifier(body.type, body.value);
        return sendJson(res, 200, { validation: result });
      }

      // KYB Applications CRUD & Lifecycle
      if (method === 'GET' && pathname === '/api/applications') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return;
        const statusFilter = urlObj.searchParams.get('status');
        const tierFilter = urlObj.searchParams.get('riskTier');
        let list = state.applications;
        if (statusFilter) list = list.filter((a) => a.status === statusFilter);
        if (tierFilter) {
          list = list.filter((a) => a.lastAssessment && a.lastAssessment.risk.riskTier === tierFilter);
        }
        return sendJson(res, 200, { applications: list });
      }

      if (method === 'POST' && pathname === '/api/applications') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'reviewer']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const created = createApplication(state, body, actor);
        persist();
        await notifyEvent('application.created', {
          applicationId: created.application.id,
          legalName: created.application.legalName,
          riskTier: created.assessment.risk.riskTier,
        });
        return sendJson(res, 201, created);
      }

      const appDetailMatch = pathname.match(/^\/api\/applications\/([^/]+)$/);
      if (method === 'GET' && appDetailMatch) {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return;
        const appId = decodeURIComponent(appDetailMatch[1]);
        const app = state.applications.find((a) => a.id === appId);
        if (!app) return sendJson(res, 404, { code: 'APPLICATION_NOT_FOUND', error: `Application not found: ${appId}` });
        return sendJson(res, 200, { application: app });
      }

      const appAssessMatch = pathname.match(/^\/api\/applications\/([^/]+)\/assess$/);
      if (method === 'POST' && appAssessMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'reviewer']);
        if (!actor) return;
        const appId = decodeURIComponent(appAssessMatch[1]);
        const assessment = assessApplication(state, appId, actor);
        persist();
        await notifyEvent('application.assessed', {
          applicationId: appId,
          riskTier: assessment.risk.riskTier,
          score: assessment.risk.score,
        });
        return sendJson(res, 200, { assessment });
      }

      const appDocMatch = pathname.match(/^\/api\/applications\/([^/]+)\/documents$/);
      if (method === 'POST' && appDocMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'reviewer']);
        if (!actor) return;
        const appId = decodeURIComponent(appDocMatch[1]);
        const body = await readJsonBody(req);
        const result = attachDocument(state, appId, body, actor, 'internal');
        persist();
        await notifyEvent('document.attached', {
          applicationId: appId,
          docId: result.document.id,
          docType: result.document.docType,
        });
        return sendJson(res, 201, result);
      }

      const appDocVerifyMatch = pathname.match(/^\/api\/applications\/([^/]+)\/documents\/([^/]+)\/verify$/);
      if (method === 'POST' && appDocVerifyMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'reviewer']);
        if (!actor) return;
        const appId = decodeURIComponent(appDocVerifyMatch[1]);
        const docId = decodeURIComponent(appDocVerifyMatch[2]);
        const body = await readJsonBody(req);
        const result = verifyDocument(state, appId, docId, body, actor);
        persist();
        return sendJson(res, 200, result);
      }

      const appApproveMatch = pathname.match(/^\/api\/applications\/([^/]+)\/approve$/);
      if (method === 'POST' && appApproveMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'reviewer']);
        if (!actor) return;
        const appId = decodeURIComponent(appApproveMatch[1]);
        const body = await readJsonBody(req);
        const result = approveApplication(state, appId, body, actor);
        persist();
        await notifyEvent('application.approved', {
          applicationId: appId,
          legalName: result.application.legalName,
          certId: result.certificate.certId,
          riskTier: result.assessment.risk.riskTier,
        });
        return sendJson(res, 200, result);
      }

      const appRejectMatch = pathname.match(/^\/api\/applications\/([^/]+)\/reject$/);
      if (method === 'POST' && appRejectMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'reviewer']);
        if (!actor) return;
        const appId = decodeURIComponent(appRejectMatch[1]);
        const body = await readJsonBody(req);
        const result = rejectApplication(state, appId, body, actor);
        persist();
        await notifyEvent('application.rejected', {
          applicationId: appId,
          legalName: result.application.legalName,
          certId: result.certificate.certId,
          sarFlagged: result.application.sarFlagged,
        });
        return sendJson(res, 200, result);
      }

      const appPkycMatch = pathname.match(/^\/api\/applications\/([^/]+)\/pkyc-trigger$/);
      if (method === 'POST' && appPkycMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'reviewer']);
        if (!actor) return;
        const appId = decodeURIComponent(appPkycMatch[1]);
        const body = await readJsonBody(req);
        const result = triggerPkycEvent(state, appId, body, actor);
        persist();
        await notifyEvent('pkyc.triggered', {
          applicationId: appId,
          triggerId: result.trigger.id,
          triggerType: result.trigger.triggerType,
        });
        return sendJson(res, 201, result);
      }

      // UBO Ownership Graph Routes
      if (method === 'GET' && pathname === '/api/ubo/graph') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return;
        return sendJson(res, 200, { nodes: state.uboNodes, edges: state.uboEdges });
      }

      if (method === 'POST' && pathname === '/api/ubo/nodes') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'reviewer']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const node = upsertUboNode(state, body, actor);
        persist();
        return sendJson(res, 201, { node });
      }

      if (method === 'POST' && pathname === '/api/ubo/edges') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'reviewer']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const edge = addUboEdge(state, body, actor);
        persist();
        return sendJson(res, 201, { edge });
      }

      const uboEvalMatch = pathname.match(/^\/api\/ubo\/evaluate\/([^/]+)$/);
      if (method === 'GET' && uboEvalMatch) {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return;
        const entityId = decodeURIComponent(uboEvalMatch[1]);
        const thresholdParam = urlObj.searchParams.get('thresholdBps');
        const evaluation = evaluateUboGraph(state, entityId, {
          thresholdBps: thresholdParam ? Number(thresholdParam) : 2500,
        });
        return sendJson(res, 200, { evaluation });
      }

      // Risk Waivers (Dual-Control SoD)
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return;
        return sendJson(res, 200, { waivers: state.waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'reviewer']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const waiver = requestRiskWaiver(state, body, actor);
        persist();
        return sendJson(res, 201, { waiver });
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'reviewer']);
        if (!actor) return;
        const waiverId = decodeURIComponent(waiverApproveMatch[1]);
        const body = await readJsonBody(req);
        const result = approveRiskWaiver(state, waiverId, body, actor);
        persist();
        await notifyEvent('waiver.approved', {
          waiverId: result.waiver.id,
          applicationId: result.waiver.applicationId,
          certId: result.certificate.certId,
        });
        return sendJson(res, 200, result);
      }

      // Compliance Gate & Posture Certificate
      if (method === 'POST' && pathname === '/api/gate/evaluate') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return;
        const body = await readJsonBody(req);
        const gate = evaluateKybGate(state, body);
        return sendJson(res, 200, gate);
      }

      if (method === 'POST' && pathname === '/api/posture/certificate') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'reviewer']);
        if (!actor) return;
        const certificate = issuePostureCertificate(state, actor);
        persist();
        return sendJson(res, 201, { certificate });
      }

      // Periodic Review Radar
      if (method === 'GET' && pathname === '/api/radar') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return;
        return sendJson(res, 200, scanPeriodicRadar(state));
      }

      if (method === 'POST' && pathname === '/api/radar/sweep') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'reviewer']);
        if (!actor) return;
        const report = runRadarSweep(state, actor);
        persist();
        if (report.summary.overdueCount > 0) {
          await notifyEvent('review.overdue', {
            overdueCount: report.summary.overdueCount,
            applications: report.overdueReviews.map((r) => r.applicationId),
          });
        }
        return sendJson(res, 200, report);
      }

      // Counterparty Document Portal (Admin Management + Zero-Leakage Counterparty Endpoints)
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'reviewer']);
        if (!actor) return;
        return sendJson(res, 200, { invites: state.portalInvites.map(sanitizePortalInvite) });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'reviewer']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const created = createPortalInvite(state, body, actor);
        persist();
        return sendJson(res, 201, created);
      }

      if (method === 'POST' && pathname === '/api/portal/revoke-jti') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'reviewer']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const result = revokePortalJti(state, body.jti, actor);
        persist();
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/portal/unlock') {
        const body = await readJsonBody(req);
        const session = unlockPortalInvite(state, body.inviteId, body.pin);
        persist();
        return sendJson(res, 200, session);
      }

      if (method === 'GET' && pathname === '/api/portal/view') {
        const session = requirePortalAuth(req, res);
        if (!session) return;
        const view = buildCounterpartyPortalView(state, session.applicationId);
        return sendJson(res, 200, { session: { contactName: session.contactName, jti: session.jti }, portal: view });
      }

      if (method === 'POST' && pathname === '/api/portal/documents') {
        const session = requirePortalAuth(req, res);
        if (!session) return;
        const body = await readJsonBody(req);
        const result = attachDocument(
          state,
          session.applicationId,
          {
            docType: body.docType,
            title: body.title,
            content: body.content,
            autoVerify: false,
          },
          `portal:${session.contactName}`,
          'counterparty_portal'
        );
        persist();
        await notifyEvent('document.submitted_via_portal', {
          applicationId: session.applicationId,
          docId: result.document.id,
          docType: result.document.docType,
        });
        return sendJson(res, 201, {
          document: {
            id: result.document.id,
            docType: result.document.docType,
            title: result.document.title,
            status: result.document.status,
            uploadedAt: result.document.uploadedAt,
          },
        });
      }

      // BSA Encrypted Document Vault
      if (method === 'GET' && pathname === '/api/vault/artifacts') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return;
        return sendJson(res, 200, {
          activeKekId: state.vault.activeKekId,
          artifacts: listArtifacts(state),
        });
      }

      if (method === 'POST' && pathname === '/api/vault/artifacts') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'reviewer']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const artifact = storeArtifact(state, body, actor);
        persist();
        return sendJson(res, 201, { artifact });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, res, urlObj, ['admin']);
        if (!actor) return;
        const result = rotateKek(state, actor);
        persist();
        return sendJson(res, 200, result);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'reviewer']);
        if (!actor) return;
        const artifactId = decodeURIComponent(vaultDecryptMatch[1]);
        const body = await readJsonBody(req);
        const artifact = decryptArtifact(state, artifactId, body.reason, actor);
        persist();
        return sendJson(res, 200, { artifact });
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin']);
        if (!actor) return;
        const artifactId = decodeURIComponent(vaultHoldMatch[1]);
        const body = await readJsonBody(req);
        const artifact = setLegalHold(state, artifactId, body.enabled, body.reason, actor);
        persist();
        return sendJson(res, 200, { artifact });
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin']);
        if (!actor) return;
        const artifactId = decodeURIComponent(vaultShredMatch[1]);
        const body = await readJsonBody(req);
        const artifact = shredArtifact(state, artifactId, body.reason, actor);
        persist();
        return sendJson(res, 200, { artifact });
      }

      // Certificates & Signing Keys
      if (method === 'GET' && pathname === '/api/certificates') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return;
        return sendJson(res, 200, { certificates: state.certificates });
      }

      const certDetailMatch = pathname.match(/^\/api\/certificates\/([^/]+)$/);
      if (method === 'GET' && certDetailMatch) {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return;
        const certId = decodeURIComponent(certDetailMatch[1]);
        const cert = state.certificates.find((c) => c.certId === certId);
        if (!cert) return sendJson(res, 404, { code: 'CERT_NOT_FOUND', error: `Certificate not found: ${certId}` });
        return sendJson(res, 200, { certificate: cert });
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, res, urlObj, ['admin']);
        if (!actor) return;
        const nextKey = rotateSigningKeys(state);
        appendAudit(state, {
          actor,
          action: 'SIGNING_KEY_ROTATED',
          resourceType: 'signing_key',
          resourceId: nextKey.kid,
          details: { kid: nextKey.kid },
        });
        persist();
        return sendJson(res, 200, { activeKid: nextKey.kid, jwks: getJwks(state) });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'reviewer']);
        if (!actor) return;
        return sendJson(res, 200, {
          webhooks: state.webhooks.map((w) => ({
            id: w.id,
            name: w.name,
            url: w.url,
            events: w.events,
            active: w.active,
            createdAt: w.createdAt,
            rotatedAt: w.rotatedAt || null,
          })),
          deliveries: state.webhookDeliveries.slice(-50),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, res, urlObj, ['admin']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const webhook = registerWebhook(state, body, actor, { allowLocalhost: allowLocalhostWebhooks });
        persist();
        return sendJson(res, 201, { webhook });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin']);
        if (!actor) return;
        const whId = decodeURIComponent(whRotateMatch[1]);
        const webhook = rotateWebhookSecret(state, whId, actor);
        persist();
        return sendJson(res, 200, { webhook });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin']);
        if (!actor) return;
        const delId = decodeURIComponent(whReplayMatch[1]);
        const delivery = await replayDelivery(state, delId, actor, { allowLocalhost: allowLocalhostWebhooks });
        persist();
        return sendJson(res, 200, { delivery });
      }

      // API Key Management (Admin Only)
      if (method === 'GET' && pathname === '/api/api-keys') {
        const actor = requireAuth(req, res, urlObj, ['admin']);
        if (!actor) return;
        return sendJson(res, 200, {
          apiKeys: state.apiKeys.map((k) => ({
            id: k.id,
            name: k.name,
            role: k.role,
            active: k.active,
            prefix: `${k.key.slice(0, 10)}...`,
          })),
        });
      }

      if (method === 'POST' && pathname === '/api/api-keys') {
        const actor = requireAuth(req, res, urlObj, ['admin']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const role = String(body.role || 'reviewer').trim().toLowerCase();
        if (!['admin', 'reviewer', 'auditor'].includes(role)) {
          return sendJson(res, 400, { code: 'INVALID_ROLE', error: 'Role must be admin, reviewer, or auditor.' });
        }
        const name = String(body.name || 'API Client').trim();
        const key = `kb_${role.slice(0, 3)}_${crypto.randomBytes(16).toString('hex')}`;
        const rec = {
          key,
          id: body.id ? String(body.id).trim() : `usr_${crypto.randomBytes(4).toString('hex')}`,
          name,
          role,
          active: true,
          createdAt: new Date().toISOString(),
          createdBy: actorLabel(actor),
        };
        state.apiKeys.push(rec);
        appendAudit(state, {
          actor,
          action: 'API_KEY_CREATED',
          resourceType: 'api_key',
          resourceId: rec.id,
          details: { name: rec.name, role: rec.role },
        });
        persist();
        return sendJson(res, 201, { apiKey: rec });
      }

      // Audit Ledger & Integrity Verification
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return;
        const verification = verifyAuditChain(state);
        return sendJson(res, 200, {
          verification,
          entries: state.auditLog.slice(-100).reverse(),
        });
      }

      // Audit-Ready Exports (UTF-8 BOM CSV & Printable A4 Regulatory Pack HTML)
      if (method === 'GET' && pathname === '/api/exports/applications.csv') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return;
        const buf = exportApplicationsCsv(state);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="kybforge-applications.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/ubo.csv') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return;
        const buf = exportUboRegistryCsv(state);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="kybforge-ubo-registry.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/radar.csv') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return;
        const buf = exportRadarCsv(state);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="kybforge-periodic-radar.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return;
        const buf = exportAuditCsv(state);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="kybforge-audit-ledger.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/regulatory-pack.html') {
        const actor = requireAuth(req, res, urlObj);
        if (!actor) return;
        const html = renderRegulatoryExaminationPackHtml(state);
        return sendBuffer(res, 200, Buffer.from(html, 'utf8'), 'text/html; charset=utf-8');
      }

      return sendJson(res, 404, { code: 'NOT_FOUND', error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      const status = err.status || 500;
      const code = err.code || 'INTERNAL_SERVER_ERROR';
      return sendJson(res, status, {
        code,
        error: err.message || 'Internal server error',
        ...(err.blockers ? { blockers: err.blockers } : {}),
        ...(err.gaps ? { gaps: err.gaps } : {}),
        ...(err.missingDocuments ? { missingDocuments: err.missingDocuments } : {}),
      });
    }
  });

  return {
    server,
    getState: () => state,
    close: () =>
      new Promise((resolve) => {
        sseHub.closeAll();
        server.close(() => resolve());
      }),
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3068);
  const dataFile = process.env.KYBFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'kybforge-state.json');
  const instance = createKybForgeServer({
    dataFile,
    allowLocalhostWebhooks: process.env.ALLOW_LOCALHOST_WEBHOOKS === 'true',
  });
  instance.server.listen(port, '127.0.0.1', () => {
    process.stdout.write(`KYBForge listening on http://127.0.0.1:${port}\n`);
  });
}

module.exports = { createKybForgeServer };
