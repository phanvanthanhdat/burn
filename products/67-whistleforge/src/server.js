'use strict';

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { URL } = require('node:url');

const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const {
  getJwks,
  rotateSigningKeys,
  verifyPortalToken,
  hasPrototypePollutionKeys,
  sanitizeObject,
  verifyAuditChain,
  appendAudit,
  verifyCertificateWithJwks,
} = require('./security');
const { listJurisdictions, listCategories, evaluateCaseSla } = require('./jurisdiction-engine');
const {
  storeArtifact,
  decryptArtifact,
  rotateKek,
  setLegalHold,
  shredArtifact,
  listArtifacts,
} = require('./vault-engine');
const { addInvestigator, listInvestigators, assertNotRecused, declareRecusal } = require('./recusal-engine');
const {
  submitAnonymousReport,
  verifyReporterCredentials,
  openReporterMailbox,
  postReporterMessage,
  listCasesForActor,
  getCaseDetails,
  acknowledgeCase,
  postInvestigatorMessage,
  assignInvestigator,
  extendFeedbackDeadline,
  proposeClosure,
  approveClosure,
} = require('./case-engine');
const {
  ensureCheckinsForCase,
  recordCheckin,
  reportRetaliationIncident,
  resolveRetaliationIncident,
  listRetaliationOverview,
} = require('./retaliation-engine');
const {
  requestGovernanceWaiver,
  approveGovernanceWaiver,
  createBoardPortalLink,
  revokeBoardPortalLink,
  verifyBoardPortalPin,
  evaluateComplianceGate,
  issuePostureCertificate,
  buildBoardPortalSnapshot,
} = require('./governance-engine');
const { runStatutoryRadarSweep } = require('./radar-engine');
const { registerWebhook, rotateWebhookSecret, emitWebhookEvent, replayDelivery } = require('./webhook-engine');
const { exportCasesCsv, exportRecusalsCsv, exportAuditCsv, renderBoardAuditHtmlPack } = require('./exporters');
const { createSeedState } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 2 * 1024 * 1024;

const STRICT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

const CONTENT_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function applySecurityHeaders(res, isHtml = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  res.setHeader('Cache-Control', 'no-store');
  if (isHtml) {
    res.setHeader('Content-Security-Policy', STRICT_CSP);
  }
}

function sendJson(res, statusCode, payload) {
  applySecurityHeaders(res, false);
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
  });
  res.end(body);
}

function sendError(res, err) {
  const status = err && Number.isInteger(err.status) ? err.status : 500;
  sendJson(res, status, {
    code: (err && err.code) || 'INTERNAL_ERROR',
    error: (err && err.message) || 'Unexpected server error.',
  });
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        const err = new Error('Payload too large (max 2MB).');
        err.status = 413;
        err.code = 'PAYLOAD_TOO_LARGE';
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw.trim()) return resolve({});
      if (hasPrototypePollutionKeys(raw)) {
        const err = new Error('Forbidden prototype pollution key in JSON payload.');
        err.status = 400;
        err.code = 'PROTOTYPE_POLLUTION_BLOCKED';
        return reject(err);
      }
      try {
        const parsed = JSON.parse(raw);
        resolve(sanitizeObject(parsed));
      } catch {
        const err = new Error('Invalid JSON payload.');
        err.status = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, fileName, allowCors = false) {
  const filePath = path.join(PUBLIC_DIR, fileName);
  if (!fs.existsSync(filePath)) {
    sendJson(res, 404, { code: 'NOT_FOUND', error: 'Static asset not found.' });
    return;
  }
  const ext = path.extname(fileName);
  const contentType = CONTENT_TYPES[ext] || 'application/octet-stream';
  const buf = fs.readFileSync(filePath);
  applySecurityHeaders(res, ext === '.html');
  if (allowCors) {
    res.setHeader('Access-Control-Allow-Origin', '*');
  }
  res.writeHead(200, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
  });
  res.end(buf);
}

function createServer(options = {}) {
  const store = new AtomicStore(options.dataFile || null);
  let state = store.load();
  if (!state) {
    state = createSeedState();
    store.save(state);
  }
  const sseHub = new SseHub();
  const webhookOptions = { allowLocalhost: Boolean(options.allowLocalhostWebhooks) };

  function persist() {
    store.save(state);
  }

  function authenticate(req, allowedRoles = ['admin', 'investigator', 'auditor']) {
    const key = req.headers['x-api-key'] || (req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
    const actor = key && state.apiKeys[key];
    if (!actor) {
      const err = new Error('Missing or invalid X-API-Key.');
      err.status = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    if (!allowedRoles.includes(actor.role)) {
      const err = new Error(`Role '${actor.role}' is not permitted for this operation.`);
      err.status = 403;
      err.code = 'FORBIDDEN_ROLE';
      throw err;
    }
    return actor;
  }

  function buildOverview(actor) {
    const cases = listCasesForActor(state, actor);
    const gate = evaluateComplianceGate(state);
    const audit = verifyAuditChain(state);
    const openCases = state.cases.filter((c) => c.status !== 'closed');
    const ackedCount = state.cases.filter((c) => Boolean(c.acknowledgedAt)).length;
    const totalRecusals = state.cases.reduce((acc, c) => acc + c.recusals.length, 0);
    return {
      workspace: state.workspace,
      actor: { id: actor.id, name: actor.name, role: actor.role, investigatorId: actor.investigatorId || null },
      metrics: {
        totalCases: state.cases.length,
        openCases: openCases.length,
        closedCases: state.cases.length - openCases.length,
        boardEscalatedCount: state.cases.filter((c) => c.boardAuditEscalated).length,
        acknowledgedCount: ackedCount,
        totalRecusalsEnforced: totalRecusals,
        openRetaliationAlerts: state.retaliationIncidents.filter((r) => r.status === 'open_escalated').length,
        vaultArtifactCount: state.vault.artifacts.filter((a) => !a.shredded).length,
        certificateCount: state.certificates.length,
        activeWebhookCount: state.webhooks.filter((w) => w.active).length,
      },
      complianceGate: gate,
      auditChain: audit,
      recentCases: cases.slice(-10).reverse(),
      lastRadarSweep: state.lastRadarSweep,
    };
  }

  const server = http.createServer(async (req, res) => {
    try {
      const parsedUrl = new URL(req.url, 'http://localhost');
      const pathname = parsedUrl.pathname;
      const method = req.method.toUpperCase();

      if (method === 'OPTIONS') {
        res.writeHead(204, {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type, X-API-Key, Authorization, X-Portal-Token, X-Portal-Pin',
        });
        res.end();
        return;
      }

      // Static UI routes
      if (method === 'GET' && pathname === '/') return serveStaticFile(res, 'index.html');
      if (method === 'GET' && pathname === '/drop') return serveStaticFile(res, 'drop.html');
      if (method === 'GET' && pathname === '/portal') return serveStaticFile(res, 'portal.html');
      if (method === 'GET' && pathname === '/app.js') return serveStaticFile(res, 'app.js');
      if (method === 'GET' && pathname === '/drop.js') return serveStaticFile(res, 'drop.js');
      if (method === 'GET' && pathname === '/portal.js') return serveStaticFile(res, 'portal.js');
      if (method === 'GET' && pathname === '/styles.css') return serveStaticFile(res, 'styles.css');
      if (method === 'GET' && pathname === '/widget.js') return serveStaticFile(res, 'widget.js', true);

      // Public health, JWKS & Speak-Up Channel Info (zero-IP public endpoints)
      if (method === 'GET' && pathname === '/health') {
        const audit = verifyAuditChain(state);
        const gate = evaluateComplianceGate(state);
        return sendJson(res, 200, {
          status: 'ok',
          product: 'WhistleForge',
          version: state.version,
          zeroIpPolicy: true,
          complianceDecision: gate.decision,
          auditChainValid: audit.valid,
          totalCases: state.cases.length,
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        res.setHeader('Access-Control-Allow-Origin', '*');
        return sendJson(res, 200, getJwks(state));
      }

      if (method === 'GET' && pathname === '/api/public/channel-info') {
        res.setHeader('Access-Control-Allow-Origin', '*');
        return sendJson(res, 200, {
          workspaceName: state.workspace.name,
          defaultJurisdiction: state.workspace.defaultJurisdiction,
          zeroIpPolicy: true,
          allowAnonymousReporting: true,
          dataResidency: state.workspace.dataResidency,
          jurisdictions: listJurisdictions(),
          categories: listCategories(),
          dropPath: '/drop',
        });
      }

      // Zero-IP Public Anonymous Intake & Two-Way Reporter Mailbox
      if (method === 'POST' && pathname === '/api/public/intake') {
        const body = await readJsonBody(req);
        // Deliberately ignore req.socket.remoteAddress, X-Forwarded-For, User-Agent, Referer
        const result = submitAnonymousReport(state, body);
        const createdCase = state.cases.find((c) => c.id === result.caseId);
        if (createdCase) ensureCheckinsForCase(state, createdCase);
        persist();
        sseHub.broadcast('case.submitted', {
          caseCode: result.caseCode,
          jurisdiction: result.jurisdiction,
          boardAuditEscalated: result.boardAuditEscalated,
          recusedCount: result.recusedCount,
        });
        await emitWebhookEvent(
          state,
          'case.submitted',
          {
            caseCode: result.caseCode,
            jurisdiction: result.jurisdiction,
            boardAuditEscalated: result.boardAuditEscalated,
            recusedCount: result.recusedCount,
            ackDueAt: result.ackDueAt,
          },
          webhookOptions
        );
        persist();
        return sendJson(res, 201, result);
      }

      if (method === 'POST' && pathname === '/api/public/mailbox/open') {
        const body = await readJsonBody(req);
        const mailbox = openReporterMailbox(state, body);
        return sendJson(res, 200, { mailbox });
      }

      if (method === 'POST' && pathname === '/api/public/mailbox/message') {
        const body = await readJsonBody(req);
        const posted = postReporterMessage(state, body);
        persist();
        sseHub.broadcast('case.reporter_message', { caseCode: posted.caseCode, messageId: posted.messageId });
        await emitWebhookEvent(
          state,
          'case.reporter_message',
          { caseCode: posted.caseCode, messageId: posted.messageId },
          webhookOptions
        );
        persist();
        return sendJson(res, 201, posted);
      }

      if (method === 'POST' && pathname === '/api/public/mailbox/retaliation') {
        const body = await readJsonBody(req);
        const caseObj = verifyReporterCredentials(state, body.caseCode, body.accessKey);
        const incident = reportRetaliationIncident(
          state,
          { caseId: caseObj.id, actionType: body.actionType, description: body.description },
          'anonymous_reporter',
          { fromAnonymousReporter: true }
        );
        persist();
        sseHub.broadcast('retaliation.reported', { caseCode: caseObj.caseCode, incidentId: incident.id });
        await emitWebhookEvent(
          state,
          'retaliation.reported',
          { caseCode: caseObj.caseCode, incidentId: incident.id, actionType: incident.actionType },
          webhookOptions
        );
        persist();
        return sendJson(res, 201, { incident });
      }

      // Zero-Leakage PIN-Gated Board Audit Committee Portal
      if (method === 'POST' && pathname === '/api/portal/verify') {
        const body = await readJsonBody(req);
        const token = body.token || req.headers['x-portal-token'];
        const pin = body.pin || req.headers['x-portal-pin'];
        const verified = verifyPortalToken(state, token);
        if (!verified.ok) {
          return sendJson(res, verified.status, { code: verified.code, error: 'Invalid, expired, or revoked Board Portal token.' });
        }
        const pinOk = verifyBoardPortalPin(state, verified.payload.linkId, pin);
        if (!pinOk) {
          return sendJson(res, 401, { code: 'PORTAL_INVALID_PIN', error: 'Invalid Board Audit Committee PIN.' });
        }
        const snapshot = buildBoardPortalSnapshot(state, verified.payload);
        return sendJson(res, 200, { verified: true, snapshot });
      }

      if (method === 'GET' && pathname === '/api/portal/report.html') {
        const token = parsedUrl.searchParams.get('token') || req.headers['x-portal-token'];
        const pin = parsedUrl.searchParams.get('pin') || req.headers['x-portal-pin'];
        const verified = verifyPortalToken(state, token);
        if (!verified.ok) {
          return sendJson(res, verified.status, { code: verified.code, error: 'Invalid or revoked Board Portal token.' });
        }
        if (!verifyBoardPortalPin(state, verified.payload.linkId, pin)) {
          return sendJson(res, 401, { code: 'PORTAL_INVALID_PIN', error: 'Invalid Board Audit Committee PIN.' });
        }
        const html = renderBoardAuditHtmlPack(state);
        applySecurityHeaders(res, true);
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(html);
        return;
      }

      // Authenticated SSE Stream
      if (method === 'GET' && pathname === '/api/events') {
        const keyFromQuery = parsedUrl.searchParams.get('apiKey');
        if (keyFromQuery && !req.headers['x-api-key']) {
          req.headers['x-api-key'] = keyFromQuery;
        }
        authenticate(req, ['admin', 'investigator', 'auditor']);
        sseHub.subscribe(req, res);
        return;
      }

      // Authenticated Overview & Metadata
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = authenticate(req);
        return sendJson(res, 200, buildOverview(actor));
      }

      if (method === 'GET' && pathname === '/api/jurisdictions') {
        authenticate(req);
        return sendJson(res, 200, { jurisdictions: listJurisdictions(), categories: listCategories() });
      }

      // Investigators & COI Ethical Wall
      if (method === 'GET' && pathname === '/api/investigators') {
        authenticate(req);
        return sendJson(res, 200, { investigators: listInvestigators(state) });
      }

      if (method === 'POST' && pathname === '/api/investigators') {
        const actor = authenticate(req, ['admin']);
        const body = await readJsonBody(req);
        const investigator = addInvestigator(state, body, actor);
        persist();
        return sendJson(res, 201, { investigator });
      }

      // Cases endpoints (with strict Ethical Wall Enforcement)
      if (method === 'GET' && pathname === '/api/cases') {
        const actor = authenticate(req);
        return sendJson(res, 200, { cases: listCasesForActor(state, actor) });
      }

      const caseDetailMatch = pathname.match(/^\/api\/cases\/([^/]+)$/);
      if (method === 'GET' && caseDetailMatch) {
        const actor = authenticate(req, ['admin', 'investigator']);
        const details = getCaseDetails(state, decodeURIComponent(caseDetailMatch[1]), actor);
        persist();
        return sendJson(res, 200, { case: details });
      }

      const caseAckMatch = pathname.match(/^\/api\/cases\/([^/]+)\/acknowledge$/);
      if (method === 'POST' && caseAckMatch) {
        const actor = authenticate(req, ['admin', 'investigator']);
        const body = await readJsonBody(req);
        const resAck = acknowledgeCase(state, decodeURIComponent(caseAckMatch[1]), body, actor);
        persist();
        sseHub.broadcast('case.acknowledged', { caseCode: resAck.caseSummary.caseCode, certId: resAck.certificate.certId });
        await emitWebhookEvent(
          state,
          'case.acknowledged',
          { caseCode: resAck.caseSummary.caseCode, certId: resAck.certificate.certId },
          webhookOptions
        );
        persist();
        return sendJson(res, 200, resAck);
      }

      const caseMsgMatch = pathname.match(/^\/api\/cases\/([^/]+)\/messages$/);
      if (method === 'POST' && caseMsgMatch) {
        const actor = authenticate(req, ['admin', 'investigator']);
        const body = await readJsonBody(req);
        const resMsg = postInvestigatorMessage(state, decodeURIComponent(caseMsgMatch[1]), body, actor);
        persist();
        sseHub.broadcast('case.investigator_message', { caseId: decodeURIComponent(caseMsgMatch[1]), messageId: resMsg.message.id });
        return sendJson(res, 201, resMsg);
      }

      const caseAssignMatch = pathname.match(/^\/api\/cases\/([^/]+)\/assign$/);
      if (method === 'POST' && caseAssignMatch) {
        const actor = authenticate(req, ['admin', 'investigator']);
        const body = await readJsonBody(req);
        const updated = assignInvestigator(state, decodeURIComponent(caseAssignMatch[1]), body.investigatorId, actor);
        persist();
        return sendJson(res, 200, { case: updated });
      }

      const caseRecuseMatch = pathname.match(/^\/api\/cases\/([^/]+)\/recuse$/);
      if (method === 'POST' && caseRecuseMatch) {
        const actor = authenticate(req, ['admin', 'investigator']);
        const body = await readJsonBody(req);
        const resRecuse = declareRecusal(state, decodeURIComponent(caseRecuseMatch[1]), body, actor);
        persist();
        sseHub.broadcast('case.recusal_declared', { caseId: decodeURIComponent(caseRecuseMatch[1]), recused: resRecuse.recusal.investigatorId });
        return sendJson(res, 201, resRecuse);
      }

      const caseExtendMatch = pathname.match(/^\/api\/cases\/([^/]+)\/extend$/);
      if (method === 'POST' && caseExtendMatch) {
        const actor = authenticate(req, ['admin', 'investigator']);
        const body = await readJsonBody(req);
        const updated = extendFeedbackDeadline(state, decodeURIComponent(caseExtendMatch[1]), body, actor);
        persist();
        return sendJson(res, 200, { case: updated });
      }

      const caseProposeCloseMatch = pathname.match(/^\/api\/cases\/([^/]+)\/propose-closure$/);
      if (method === 'POST' && caseProposeCloseMatch) {
        const actor = authenticate(req, ['admin', 'investigator']);
        const body = await readJsonBody(req);
        const resClose = proposeClosure(state, decodeURIComponent(caseProposeCloseMatch[1]), body, actor);
        persist();
        return sendJson(res, 200, resClose);
      }

      const caseApproveCloseMatch = pathname.match(/^\/api\/cases\/([^/]+)\/approve-closure$/);
      if (method === 'POST' && caseApproveCloseMatch) {
        const actor = authenticate(req, ['admin', 'investigator']);
        const resApproved = approveClosure(state, decodeURIComponent(caseApproveCloseMatch[1]), actor);
        persist();
        sseHub.broadcast('case.closed', { caseCode: resApproved.caseSummary.caseCode, outcome: resApproved.caseSummary.outcome });
        await emitWebhookEvent(
          state,
          'case.closed',
          { caseCode: resApproved.caseSummary.caseCode, outcome: resApproved.caseSummary.outcome, certId: resApproved.certificate.certId },
          webhookOptions
        );
        persist();
        return sendJson(res, 200, resApproved);
      }

      // Anti-Retaliation Shield
      if (method === 'GET' && pathname === '/api/retaliation') {
        authenticate(req);
        return sendJson(res, 200, listRetaliationOverview(state));
      }

      const checkinMatch = pathname.match(/^\/api\/retaliation\/checkins\/([^/]+)\/complete$/);
      if (method === 'POST' && checkinMatch) {
        const actor = authenticate(req, ['admin', 'investigator']);
        const body = await readJsonBody(req);
        const checkin = recordCheckin(state, decodeURIComponent(checkinMatch[1]), body, actor);
        persist();
        return sendJson(res, 200, { checkin });
      }

      if (method === 'POST' && pathname === '/api/retaliation/incidents') {
        const actor = authenticate(req, ['admin', 'investigator']);
        const body = await readJsonBody(req);
        const incident = reportRetaliationIncident(state, body, actor);
        persist();
        sseHub.broadcast('retaliation.reported', { caseCode: incident.caseCode, incidentId: incident.id });
        await emitWebhookEvent(
          state,
          'retaliation.reported',
          { caseCode: incident.caseCode, incidentId: incident.id, actionType: incident.actionType },
          webhookOptions
        );
        persist();
        return sendJson(res, 201, { incident });
      }

      const retResolveMatch = pathname.match(/^\/api\/retaliation\/incidents\/([^/]+)\/resolve$/);
      if (method === 'POST' && retResolveMatch) {
        const actor = authenticate(req, ['admin', 'investigator']);
        const body = await readJsonBody(req);
        const resolved = resolveRetaliationIncident(state, decodeURIComponent(retResolveMatch[1]), body, actor);
        persist();
        return sendJson(res, 200, resolved);
      }

      // AES-256-GCM AAD Evidence Vault (with COI Ethical Wall Guard)
      if (method === 'GET' && pathname === '/api/vault/artifacts') {
        authenticate(req);
        return sendJson(res, 200, {
          activeKekId: state.vault.activeKekId,
          kekCount: Object.keys(state.vault.keks).length,
          artifacts: listArtifacts(state),
        });
      }

      if (method === 'POST' && pathname === '/api/vault/artifacts') {
        const actor = authenticate(req, ['admin', 'investigator']);
        const body = await readJsonBody(req);
        if (body.caseId) {
          const targetCase = state.cases.find((c) => c.id === body.caseId || c.caseCode === body.caseId);
          if (targetCase) assertNotRecused(targetCase, actor);
        }
        const artifact = storeArtifact(state, body, actor);
        persist();
        return sendJson(res, 201, { artifact });
      }

      const vaultDecMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecMatch) {
        const actor = authenticate(req, ['admin', 'investigator']);
        const body = await readJsonBody(req);
        const decrypted = decryptArtifact(state, decodeURIComponent(vaultDecMatch[1]), body.reason, actor, {
          ethicalWallCheck: (caseId, act) => {
            const c = state.cases.find((item) => item.id === caseId);
            if (c) assertNotRecused(c, act);
          },
        });
        persist();
        return sendJson(res, 200, { artifact: decrypted });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = authenticate(req, ['admin']);
        const rotated = rotateKek(state, actor);
        persist();
        return sendJson(res, 200, rotated);
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = authenticate(req, ['admin']);
        const body = await readJsonBody(req);
        const artifact = setLegalHold(state, decodeURIComponent(vaultHoldMatch[1]), body.enabled, body.reason, actor);
        persist();
        return sendJson(res, 200, { artifact });
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = authenticate(req, ['admin']);
        const body = await readJsonBody(req);
        const artifact = shredArtifact(state, decodeURIComponent(vaultShredMatch[1]), body.reason, actor);
        persist();
        return sendJson(res, 200, { artifact });
      }

      // Governance Waivers, Board Portal Links, Gate & Certificates
      if (method === 'GET' && pathname === '/api/waivers') {
        authenticate(req);
        return sendJson(res, 200, { waivers: state.waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = authenticate(req, ['admin', 'investigator']);
        const body = await readJsonBody(req);
        const waiver = requestGovernanceWaiver(state, body, actor);
        persist();
        return sendJson(res, 201, { waiver });
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        const actor = authenticate(req, ['admin', 'investigator']);
        const resWav = approveGovernanceWaiver(state, decodeURIComponent(waiverApproveMatch[1]), actor);
        persist();
        return sendJson(res, 200, resWav);
      }

      if (method === 'GET' && pathname === '/api/portal-links') {
        authenticate(req);
        const links = state.portalLinks.map(({ pinHash, ...rest }) => rest);
        return sendJson(res, 200, { portalLinks: links });
      }

      if (method === 'POST' && pathname === '/api/portal-links') {
        const actor = authenticate(req, ['admin']);
        const body = await readJsonBody(req);
        const created = createBoardPortalLink(state, body, actor);
        persist();
        return sendJson(res, 201, { portalLink: created });
      }

      const portalRevokeMatch = pathname.match(/^\/api\/portal-links\/([^/]+)\/revoke$/);
      if (method === 'POST' && portalRevokeMatch) {
        const actor = authenticate(req, ['admin']);
        const revoked = revokeBoardPortalLink(state, decodeURIComponent(portalRevokeMatch[1]), actor);
        persist();
        return sendJson(res, 200, { portalLink: revoked });
      }

      if (method === 'POST' && pathname === '/api/gate/evaluate') {
        authenticate(req);
        const body = await readJsonBody(req);
        const gate = evaluateComplianceGate(state, body);
        return sendJson(res, gate.decision === 'ALLOW' ? 200 : 409, gate);
      }

      if (method === 'POST' && pathname === '/api/radar/sweep') {
        const actor = authenticate(req, ['admin', 'investigator']);
        const summary = runStatutoryRadarSweep(state, actor);
        persist();
        sseHub.broadcast('radar.swept', { totalAlerts: summary.totalAlerts, criticalCount: summary.criticalCount });
        if (summary.criticalCount > 0) {
          await emitWebhookEvent(state, 'radar.critical_alerts', summary, webhookOptions);
          persist();
        }
        return sendJson(res, 200, { sweep: summary });
      }

      if (method === 'GET' && pathname === '/api/certificates') {
        authenticate(req);
        return sendJson(res, 200, { certificates: state.certificates });
      }

      const certGetMatch = pathname.match(/^\/api\/certificates\/([^/]+)$/);
      if (method === 'GET' && certGetMatch) {
        authenticate(req);
        const cert = state.certificates.find((c) => c.certId === decodeURIComponent(certGetMatch[1]));
        if (!cert) return sendJson(res, 404, { code: 'CERT_NOT_FOUND', error: 'Certificate not found.' });
        return sendJson(res, 200, { certificate: cert });
      }

      if (method === 'POST' && pathname === '/api/certificates/posture') {
        const actor = authenticate(req, ['admin']);
        const cert = issuePostureCertificate(state, actor);
        persist();
        return sendJson(res, 201, { certificate: cert });
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        authenticate(req);
        const body = await readJsonBody(req);
        const result = verifyCertificateWithJwks(body.certificate || body, getJwks(state));
        return sendJson(res, 200, { verification: result });
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = authenticate(req, ['admin']);
        const nextKey = rotateSigningKeys(state);
        appendAudit(state, {
          actor,
          action: 'ED25519_JWKS_ROTATED',
          resourceType: 'signing_key',
          resourceId: nextKey.kid,
          details: { kid: nextKey.kid },
        });
        persist();
        return sendJson(res, 200, { activeKid: nextKey.kid, jwks: getJwks(state) });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        authenticate(req);
        return sendJson(res, 200, { webhooks: state.webhooks, deliveries: state.webhookDeliveries.slice(-50).reverse() });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = authenticate(req, ['admin']);
        const body = await readJsonBody(req);
        const webhook = registerWebhook(state, body, actor, webhookOptions);
        persist();
        return sendJson(res, 201, { webhook });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = authenticate(req, ['admin']);
        const webhook = rotateWebhookSecret(state, decodeURIComponent(whRotateMatch[1]), actor);
        persist();
        return sendJson(res, 200, { webhook });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = authenticate(req, ['admin']);
        const delivery = await replayDelivery(state, decodeURIComponent(whReplayMatch[1]), actor, webhookOptions);
        persist();
        return sendJson(res, 200, { delivery });
      }

      // Exports (Raw UTF-8 BOM CSV & XSS-Safe Printable A4 HTML)
      if (method === 'GET' && pathname === '/api/exports/cases.csv') {
        authenticate(req);
        const buf = exportCasesCsv(state);
        applySecurityHeaders(res, false);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="whistleforge-cases.csv"',
          'Content-Length': buf.length,
        });
        res.end(buf);
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/recusals.csv') {
        authenticate(req);
        const buf = exportRecusalsCsv(state);
        applySecurityHeaders(res, false);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="whistleforge-recusals.csv"',
          'Content-Length': buf.length,
        });
        res.end(buf);
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        authenticate(req);
        const buf = exportAuditCsv(state);
        applySecurityHeaders(res, false);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="whistleforge-audit.csv"',
          'Content-Length': buf.length,
        });
        res.end(buf);
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/board-pack.html') {
        authenticate(req);
        const html = renderBoardAuditHtmlPack(state);
        applySecurityHeaders(res, true);
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(html);
        return;
      }

      // Audit chain inspection & verification
      if (method === 'GET' && pathname === '/api/audit') {
        authenticate(req);
        return sendJson(res, 200, {
          integrity: verifyAuditChain(state),
          entries: state.auditLog.slice(-100).reverse(),
        });
      }

      return sendJson(res, 404, { code: 'ROUTE_NOT_FOUND', error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      return sendError(res, err);
    }
  });

  server.on('close', () => {
    sseHub.closeAll();
  });

  server.getStateForTest = () => state;
  server.persistState = persist;

  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3067);
  const dataFile = process.env.WHISTLEFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'whistleforge-state.json');
  const allowLocalhostWebhooks = process.env.WHISTLEFORGE_ALLOW_LOCALHOST_WEBHOOKS === 'true';
  const srv = createServer({ dataFile, allowLocalhostWebhooks });
  srv.listen(port, '127.0.0.1', () => {
    process.stdout.write(`WhistleForge running at http://127.0.0.1:${port}\n`);
    process.stdout.write(`  - Ethics & Compliance Command Studio: http://127.0.0.1:${port}/\n`);
    process.stdout.write(`  - Zero-IP Anonymous Drop & Mailbox:   http://127.0.0.1:${port}/drop\n`);
    process.stdout.write(`  - Board Audit Committee Portal:       http://127.0.0.1:${port}/portal\n`);
  });
}

module.exports = { createServer };
