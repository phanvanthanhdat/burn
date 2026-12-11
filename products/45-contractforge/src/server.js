'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const {
  sanitizeObject,
  buildJwks,
  verifyToken,
  verifyPin,
  verifyEd25519Certificate
} = require('./security');
const { ContractStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { ensurePlaybookSeeded, addOrUpdatePlaybookRule, analyzeContractRisk } = require('./playbook-engine');
const { computeLineDiff, addDraftVersion, submitRedlineProposal, resolveRedlineProposal } = require('./redline-engine');
const {
  getRenewalRadar,
  triggerRenewalKillSwitch,
  createObligation,
  fulfillObligation,
  getObligationRadar,
  runRadarSweep,
  evaluateDealGate
} = require('./radar-engine');
const {
  createContract,
  approveContractDeviation,
  executeContract,
  createCounterpartyPortal,
  revokeCounterpartyPortal,
  buildSanitizedCounterpartyView,
  getPortfolioSummary,
  issuePostureCertificate
} = require('./lifecycle-engine');
const { storeVaultDocument, revealVaultDocument, rotateVaultKey } = require('./vault-engine');
const { registerWebhook, rotateWebhookSecret, dispatchWebhookEvent } = require('./webhook-engine');
const {
  exportContractsCsv,
  exportObligationsCsv,
  exportRenewalsCsv,
  exportBoardPackHtml,
  exportForensicBundle,
  exportPrometheusMetrics
} = require('./exporters');
const { seedDemoWorkspace } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

function applySecurityHeaders(res, { isHtml = false } = {}) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (isHtml) {
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"
    );
  }
}

function sendJson(res, status, payload) {
  applySecurityHeaders(res);
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body)
  });
  res.end(body);
}

function sendBuffer(res, status, buffer, contentType, extraHeaders = {}) {
  applySecurityHeaders(res, { isHtml: contentType.startsWith('text/html') });
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': buffer.length,
    ...extraHeaders
  });
  res.end(buffer);
}

function readJsonBody(req, maxBytes = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        const err = new Error('Request payload exceeds maximum limit');
        err.status = 413;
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
        const err = new Error('Invalid JSON request body');
        err.status = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function extractApiKey(req, urlObj) {
  const auth = req.headers.authorization || '';
  if (auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  if (req.headers['x-api-key']) {
    return String(req.headers['x-api-key']).trim();
  }
  if (urlObj.searchParams.get('apiKey')) {
    return urlObj.searchParams.get('apiKey').trim();
  }
  return null;
}

function requireRole(authKey, allowedRoles) {
  if (!authKey) {
    const err = new Error('Valid API key is required');
    err.status = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  if (!allowedRoles.includes(authKey.role)) {
    const err = new Error(`Role "${authKey.role}" is not authorized for this action`);
    err.status = 403;
    err.code = 'FORBIDDEN';
    throw err;
  }
}

function getActorEmail(req, authKey, body = {}) {
  const fromHeader = req.headers['x-actor-email'];
  if (fromHeader && String(fromHeader).trim()) return String(fromHeader).trim();
  if (body && body.actorEmail && String(body.actorEmail).trim()) return String(body.actorEmail).trim();
  return `${authKey.role}@contractforge.local`;
}

function serveStaticFile(res, filename) {
  const safeName = path.basename(filename);
  const fullPath = path.join(PUBLIC_DIR, safeName);
  if (!fs.existsSync(fullPath)) {
    return sendJson(res, 404, { error: 'Static asset not found', code: 'NOT_FOUND' });
  }
  const ext = path.extname(safeName).toLowerCase();
  const contentType = MIME_TYPES[ext] || 'application/octet-stream';
  const buf = fs.readFileSync(fullPath);
  const extraHeaders = safeName === 'widget.js' ? { 'Access-Control-Allow-Origin': '*' } : {};
  return sendBuffer(res, 200, buf, contentType, extraHeaders);
}

function createContractForgeServer({
  dataFile = null,
  seedDemo = true,
  allowLocalTestWebhooks = false
} = {}) {
  const store = new ContractStore(dataFile);
  ensurePlaybookSeeded(store);
  const seedInfo = seedDemo ? seedDemoWorkspace(store) : null;
  const sseHub = new SseHub();

  const emitEvent = async (eventType, payload) => {
    sseHub.broadcast(eventType, payload);
    await dispatchWebhookEvent(store, eventType, payload, { allowLocalTestWebhooks });
  };

  const handleRequest = async (req, res) => {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // 1. Public Static UI / Portal / Widget Routes
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStaticFile(res, 'portal.html');
      }
      if (method === 'GET' && ['/app.js', '/portal.js', '/widget.js', '/styles.css'].includes(pathname)) {
        return serveStaticFile(res, pathname.slice(1));
      }

      // 2. Public Discovery, Health, JWKS, Metrics & Widget Posture Badge
      if (method === 'GET' && pathname === '/health') {
        const audit = store.verifyAuditChain();
        return sendJson(res, 200, {
          status: 'ok',
          product: 'ContractForge',
          version: '1.0.0',
          workspaceId: store.state.workspace.id,
          contractsCount: store.state.contracts.length,
          auditValid: audit.valid
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, buildJwks(store.state.signingKeys.keys));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const summary = getPortfolioSummary(store);
        const audit = store.verifyAuditChain();
        res.setHeader('Access-Control-Allow-Origin', '*');
        return sendJson(res, 200, {
          workspaceName: summary.workspace.name,
          contractsExecuted: summary.executedCount,
          avgRiskScore: summary.avgRiskScore,
          obligationsFulfilled: summary.fulfilledObligationsCount,
          auditChainVerified: audit.valid,
          activeSigningKid: store.state.signingKeys.activeKid,
          updatedAt: new Date().toISOString()
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        const metricsText = exportPrometheusMetrics(store);
        return sendBuffer(res, 200, Buffer.from(metricsText, 'utf8'), 'text/plain; version=0.0.4; charset=utf-8');
      }

      // 3. Zero-Leakage PIN-Gated Counterparty Review Portal APIs (CTCP1 Token Auth)
      if (pathname === '/api/portal/view' && method === 'POST') {
        const body = await readJsonBody(req);
        const tokenCheck = verifyToken(body.token, store.state.workspace.portalSigningSecret, store.state.revokedJtis, 'CTCP1');
        if (!tokenCheck.valid) {
          return sendJson(res, 401, { error: tokenCheck.error, code: tokenCheck.code });
        }
        const portal = store.state.portals.find((p) => p.id === tokenCheck.payload.portalId);
        if (!portal || portal.revoked) {
          return sendJson(res, 401, { error: 'Portal link has been revoked', code: 'TOKEN_REVOKED' });
        }
        if (!verifyPin(body.pin, portal.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid portal access PIN', code: 'PORTAL_PIN_INVALID' });
        }
        const contract = store.state.contracts.find((c) => c.id === portal.contractId);
        if (!contract) {
          return sendJson(res, 404, { error: 'Contract not found', code: 'CONTRACT_NOT_FOUND' });
        }
        return sendJson(res, 200, {
          portal: {
            id: portal.id,
            counterparty: portal.counterparty,
            allowRedlineSubmission: portal.allowRedlineSubmission,
            expiresAt: portal.expiresAt
          },
          contract: buildSanitizedCounterpartyView(store, contract)
        });
      }

      if (pathname === '/api/portal/redlines' && method === 'POST') {
        const body = await readJsonBody(req);
        const tokenCheck = verifyToken(body.token, store.state.workspace.portalSigningSecret, store.state.revokedJtis, 'CTCP1');
        if (!tokenCheck.valid) {
          return sendJson(res, 401, { error: tokenCheck.error, code: tokenCheck.code });
        }
        const portal = store.state.portals.find((p) => p.id === tokenCheck.payload.portalId);
        if (!portal || portal.revoked) {
          return sendJson(res, 401, { error: 'Portal link has been revoked', code: 'TOKEN_REVOKED' });
        }
        if (!verifyPin(body.pin, portal.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid portal access PIN', code: 'PORTAL_PIN_INVALID' });
        }
        if (!portal.allowRedlineSubmission) {
          return sendJson(res, 403, { error: 'Redline submission is disabled for this portal', code: 'PORTAL_READ_ONLY' });
        }
        const contract = store.state.contracts.find((c) => c.id === portal.contractId);
        if (!contract) {
          return sendJson(res, 404, { error: 'Contract not found', code: 'CONTRACT_NOT_FOUND' });
        }
        const proposal = submitRedlineProposal(store, contract, body, {
          actorEmail: body.submittedBy || portal.counterpartyEmail,
          origin: 'COUNTERPARTY_PORTAL'
        });
        await emitEvent('redline.submitted', {
          contractId: contract.id,
          proposalId: proposal.id,
          clauseType: proposal.clauseType,
          tier: proposal.riskPreview.tier
        });
        // Strip internal fallback recommendation before returning to external counterparty
        return sendJson(res, 201, {
          proposal: {
            id: proposal.id,
            contractId: proposal.contractId,
            clauseType: proposal.clauseType,
            originalText: proposal.originalText,
            proposedText: proposal.proposedText,
            rationale: proposal.rationale,
            status: proposal.status,
            createdAt: proposal.createdAt
          }
        });
      }

      // 4. Authenticated API Key Guard for all other /api/* endpoints
      const rawKey = extractApiKey(req, urlObj);
      const authKey = store.authenticateApiKey(rawKey);
      if (!authKey) {
        return sendJson(res, 401, { error: 'Missing or invalid API key', code: 'UNAUTHORIZED' });
      }
      const ALL_ROLES = ['admin', 'legal_counsel', 'finance_approver', 'revops_owner', 'auditor', 'observer'];
      const WRITE_ROLES = ['admin', 'legal_counsel', 'finance_approver', 'revops_owner'];
      const LEGAL_ADMIN = ['admin', 'legal_counsel'];
      const APPROVAL_ROLES = ['admin', 'legal_counsel', 'finance_approver'];

      // Live SSE Stream
      if (method === 'GET' && pathname === '/api/events') {
        requireRole(authKey, ALL_ROLES);
        sseHub.addClient(res);
        return;
      }

      // Summary & Posture
      if (method === 'GET' && pathname === '/api/summary') {
        requireRole(authKey, ALL_ROLES);
        const asOfDate = urlObj.searchParams.get('asOfDate') || null;
        return sendJson(res, 200, getPortfolioSummary(store, { asOfDate }));
      }

      if (method === 'POST' && pathname === '/api/posture/certify') {
        requireRole(authKey, LEGAL_ADMIN);
        const body = await readJsonBody(req);
        const actorEmail = getActorEmail(req, authKey, body);
        const result = issuePostureCertificate(store, actorEmail, body.asOfDate || null);
        return sendJson(res, 201, result);
      }

      // Playbook CRUD & Clause Risk Analyzer
      if (method === 'GET' && pathname === '/api/playbook') {
        requireRole(authKey, ALL_ROLES);
        return sendJson(res, 200, { rules: ensurePlaybookSeeded(store) });
      }

      if (method === 'POST' && pathname === '/api/playbook') {
        requireRole(authKey, LEGAL_ADMIN);
        const body = await readJsonBody(req);
        const actorEmail = getActorEmail(req, authKey, body);
        const rule = addOrUpdatePlaybookRule(store, body, actorEmail);
        return sendJson(res, 201, { rule });
      }

      if (method === 'POST' && pathname === '/api/playbook/analyze') {
        requireRole(authKey, ALL_ROLES);
        const body = await readJsonBody(req);
        const assessment = analyzeContractRisk(store, {
          text: body.text || '',
          clauses: body.clauses || [],
          financials: body.financials || {},
          direction: body.direction || 'SELL_SIDE'
        });
        return sendJson(res, 200, { assessment });
      }

      // Contracts CRUD
      if (method === 'GET' && pathname === '/api/contracts') {
        requireRole(authKey, ALL_ROLES);
        const direction = urlObj.searchParams.get('direction');
        const status = urlObj.searchParams.get('status');
        const search = (urlObj.searchParams.get('q') || '').toLowerCase();
        const items = store.state.contracts.filter((c) => {
          if (direction && c.direction !== direction.toUpperCase()) return false;
          if (status && c.status !== status.toUpperCase()) return false;
          if (search && !c.title.toLowerCase().includes(search) && !c.counterparty.toLowerCase().includes(search)) return false;
          return true;
        });
        return sendJson(res, 200, { contracts: items });
      }

      if (method === 'POST' && pathname === '/api/contracts') {
        requireRole(authKey, WRITE_ROLES);
        const body = await readJsonBody(req);
        const actorEmail = getActorEmail(req, authKey, body);
        const contract = createContract(store, body, actorEmail);
        await emitEvent('contract.created', {
          contractId: contract.id,
          title: contract.title,
          counterparty: contract.counterparty,
          riskScore: contract.riskAssessment.riskScore,
          riskBand: contract.riskAssessment.riskBand
        });
        return sendJson(res, 201, { contract });
      }

      // Contract Sub-routes: /api/contracts/:id/...
      const contractMatch = /^\/api\/contracts\/([^/]+)(?:\/(.*))?$/.exec(pathname);
      if (contractMatch) {
        const contractId = decodeURIComponent(contractMatch[1]);
        const sub = contractMatch[2] || '';
        const contract = store.state.contracts.find((c) => c.id === contractId);
        if (!contract) {
          return sendJson(res, 404, { error: 'Contract not found', code: 'CONTRACT_NOT_FOUND' });
        }

        if (method === 'GET' && sub === '') {
          requireRole(authKey, ALL_ROLES);
          const redlines = store.state.redlineProposals.filter((p) => p.contractId === contract.id);
          const obligations = store.state.obligations.filter((o) => o.contractId === contract.id);
          return sendJson(res, 200, { contract, redlines, obligations });
        }

        if (method === 'POST' && sub === 'versions') {
          requireRole(authKey, WRITE_ROLES);
          const body = await readJsonBody(req);
          const actorEmail = getActorEmail(req, authKey, body);
          const result = addDraftVersion(store, contract, {
            bodyText: body.bodyText,
            summary: body.summary,
            author: actorEmail,
            source: body.source || 'INTERNAL'
          });
          await emitEvent('contract.version.added', {
            contractId: contract.id,
            version: result.version.version,
            riskScore: result.riskAssessment.riskScore
          });
          return sendJson(res, 201, result);
        }

        if (method === 'GET' && sub === 'diff') {
          requireRole(authKey, ALL_ROLES);
          const fromV = Number(urlObj.searchParams.get('from') || Math.max(1, contract.currentVersion - 1));
          const toV = Number(urlObj.searchParams.get('to') || contract.currentVersion);
          const vA = contract.versions.find((v) => v.version === fromV);
          const vB = contract.versions.find((v) => v.version === toV);
          if (!vA || !vB) {
            return sendJson(res, 404, { error: 'Requested contract versions not found', code: 'VERSION_NOT_FOUND' });
          }
          const diff = computeLineDiff(vA.bodyText, vB.bodyText);
          return sendJson(res, 200, { contractId: contract.id, fromVersion: fromV, toVersion: toV, diff });
        }

        if (method === 'POST' && sub === 'redlines') {
          requireRole(authKey, WRITE_ROLES);
          const body = await readJsonBody(req);
          const actorEmail = getActorEmail(req, authKey, body);
          const proposal = submitRedlineProposal(store, contract, body, {
            actorEmail,
            origin: body.origin || 'INTERNAL_COUNSEL'
          });
          await emitEvent('redline.submitted', {
            contractId: contract.id,
            proposalId: proposal.id,
            clauseType: proposal.clauseType
          });
          return sendJson(res, 201, { proposal });
        }

        if (method === 'POST' && sub === 'approve') {
          requireRole(authKey, APPROVAL_ROLES);
          const body = await readJsonBody(req);
          const actorEmail = getActorEmail(req, authKey, body);
          const result = approveContractDeviation(store, contract.id, body, {
            actorEmail,
            actorRole: authKey.role
          });
          await emitEvent('contract.deviation.approved', {
            contractId: contract.id,
            track: result.approval.track,
            allTracksSatisfied: result.allTracksSatisfied,
            certId: result.certificate ? result.certificate.certId : null
          });
          return sendJson(res, 200, result);
        }

        if (method === 'POST' && sub === 'execute') {
          requireRole(authKey, LEGAL_ADMIN);
          const body = await readJsonBody(req);
          const actorEmail = getActorEmail(req, authKey, body);
          const result = executeContract(store, contract.id, body, {
            actorEmail,
            actorRole: authKey.role
          });
          await emitEvent('contract.executed', {
            contractId: contract.id,
            version: contract.currentVersion,
            certId: result.certificate.certId
          });
          return sendJson(res, 200, result);
        }

        if (method === 'POST' && sub === 'kill-switch') {
          requireRole(authKey, APPROVAL_ROLES);
          const body = await readJsonBody(req);
          const actorEmail = getActorEmail(req, authKey, body);
          const result = triggerRenewalKillSwitch(store, contract.id, body, {
            actorEmail,
            asOfDate: body.asOfDate || null
          });
          await emitEvent('renewal.kill_switch.triggered', {
            contractId: contract.id,
            actionType: result.contract.killSwitchRecord.actionType,
            avoidedExposureCents: result.contract.killSwitchRecord.avoidedExposureCents,
            certId: result.certificate.certId
          });
          return sendJson(res, 200, result);
        }
      }

      // Redlines listing & resolution
      if (method === 'GET' && pathname === '/api/redlines') {
        requireRole(authKey, ALL_ROLES);
        const contractId = urlObj.searchParams.get('contractId');
        const status = urlObj.searchParams.get('status');
        const items = store.state.redlineProposals.filter((p) => {
          if (contractId && p.contractId !== contractId) return false;
          if (status && p.status !== status.toUpperCase()) return false;
          return true;
        });
        return sendJson(res, 200, { redlines: items });
      }

      const redlineResolveMatch = /^\/api\/redlines\/([^/]+)\/resolve$/.exec(pathname);
      if (method === 'POST' && redlineResolveMatch) {
        requireRole(authKey, LEGAL_ADMIN);
        const proposalId = decodeURIComponent(redlineResolveMatch[1]);
        const body = await readJsonBody(req);
        const actorEmail = getActorEmail(req, authKey, body);
        const result = resolveRedlineProposal(store, proposalId, {
          decision: body.decision,
          resolutionNote: body.resolutionNote,
          counterText: body.counterText,
          actorEmail
        });
        await emitEvent('redline.resolved', {
          proposalId,
          contractId: result.contract.id,
          decision: result.proposal.status,
          newVersion: result.newVersion ? result.newVersion.version : null
        });
        return sendJson(res, 200, result);
      }

      // Renewal Radar & Sweep
      if (method === 'GET' && pathname === '/api/radar/renewals') {
        requireRole(authKey, ALL_ROLES);
        const asOfDate = urlObj.searchParams.get('asOfDate') || null;
        const direction = urlObj.searchParams.get('direction') || null;
        return sendJson(res, 200, getRenewalRadar(store, { asOfDate, direction }));
      }

      if (method === 'POST' && pathname === '/api/radar/sweep') {
        requireRole(authKey, WRITE_ROLES);
        const body = await readJsonBody(req);
        const actorEmail = getActorEmail(req, authKey, body);
        const result = await runRadarSweep(store, {
          asOfDate: body.asOfDate || null,
          force: Boolean(body.force),
          actorEmail,
          dispatchEvent: emitEvent
        });
        return sendJson(res, 200, result);
      }

      // Obligations CRUD & Fulfillment
      if (method === 'GET' && pathname === '/api/obligations') {
        requireRole(authKey, ALL_ROLES);
        const asOfDate = urlObj.searchParams.get('asOfDate') || null;
        const contractId = urlObj.searchParams.get('contractId') || null;
        return sendJson(res, 200, getObligationRadar(store, { asOfDate, contractId }));
      }

      if (method === 'POST' && pathname === '/api/obligations') {
        requireRole(authKey, WRITE_ROLES);
        const body = await readJsonBody(req);
        const actorEmail = getActorEmail(req, authKey, body);
        const obligation = createObligation(store, body, actorEmail);
        return sendJson(res, 201, { obligation });
      }

      const fulfillMatch = /^\/api\/obligations\/([^/]+)\/fulfill$/.exec(pathname);
      if (method === 'POST' && fulfillMatch) {
        requireRole(authKey, WRITE_ROLES);
        const obligationId = decodeURIComponent(fulfillMatch[1]);
        const body = await readJsonBody(req);
        const actorEmail = getActorEmail(req, authKey, body);
        const result = fulfillObligation(store, obligationId, {
          evidenceNote: body.evidenceNote,
          actorEmail
        });
        await emitEvent('obligation.fulfilled', {
          obligationId,
          contractId: result.obligation.contractId,
          certId: result.certificate.certId
        });
        return sendJson(res, 200, result);
      }

      // Deterministic Deal / Procurement Gate
      if (method === 'POST' && pathname === '/api/gate/evaluate') {
        requireRole(authKey, ALL_ROLES);
        const body = await readJsonBody(req);
        const evaluation = evaluateDealGate(store, {
          contractId: body.contractId,
          requireExecuted: Boolean(body.requireExecuted),
          maxRiskScore: body.maxRiskScore !== undefined ? Number(body.maxRiskScore) : 60,
          asOfDate: body.asOfDate || null
        });
        return sendJson(res, 200, evaluation);
      }

      // AES-256-GCM Contract Vault
      if (method === 'GET' && pathname === '/api/vault/documents') {
        requireRole(authKey, ['admin', 'legal_counsel', 'finance_approver', 'auditor']);
        const docs = store.state.vaultDocuments.map((d) => ({
          id: d.id,
          contractId: d.contractId,
          title: d.title,
          docType: d.docType,
          counterparty: d.counterparty,
          classification: d.classification,
          keyId: d.keyId,
          plaintextSha256: d.plaintextSha256,
          byteLength: d.byteLength,
          uploadedBy: d.uploadedBy,
          createdAt: d.createdAt,
          rewrappedAt: d.rewrappedAt || null
        }));
        return sendJson(res, 200, { activeKeyId: store.state.vaultKeys.activeKeyId, documents: docs });
      }

      if (method === 'POST' && pathname === '/api/vault/documents') {
        requireRole(authKey, LEGAL_ADMIN);
        const body = await readJsonBody(req);
        const actorEmail = getActorEmail(req, authKey, body);
        const doc = storeVaultDocument(store, body, actorEmail);
        return sendJson(res, 201, { document: doc });
      }

      const vaultRevealMatch = /^\/api\/vault\/documents\/([^/]+)\/reveal$/.exec(pathname);
      if (method === 'POST' && vaultRevealMatch) {
        requireRole(authKey, ['admin', 'legal_counsel', 'auditor']);
        const docId = decodeURIComponent(vaultRevealMatch[1]);
        const body = await readJsonBody(req);
        const actorEmail = getActorEmail(req, authKey, body);
        const doc = revealVaultDocument(store, docId, { actorEmail, reason: body.reason });
        return sendJson(res, 200, { document: doc });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-key') {
        requireRole(authKey, ['admin']);
        const body = await readJsonBody(req);
        const actorEmail = getActorEmail(req, authKey, body);
        const result = rotateVaultKey(store, actorEmail);
        return sendJson(res, 200, result);
      }

      // Counterparty Portals Admin Management
      if (method === 'GET' && pathname === '/api/portals') {
        requireRole(authKey, ['admin', 'legal_counsel', 'revops_owner', 'auditor']);
        const portals = store.state.portals.map((p) => ({
          id: p.id,
          contractId: p.contractId,
          counterparty: p.counterparty,
          counterpartyEmail: p.counterpartyEmail,
          jti: p.jti,
          allowRedlineSubmission: p.allowRedlineSubmission,
          expiresAt: p.expiresAt,
          revoked: p.revoked,
          createdBy: p.createdBy,
          createdAt: p.createdAt,
          revokedAt: p.revokedAt || null
        }));
        return sendJson(res, 200, { portals });
      }

      if (method === 'POST' && pathname === '/api/portals') {
        requireRole(authKey, ['admin', 'legal_counsel', 'revops_owner']);
        const body = await readJsonBody(req);
        const actorEmail = getActorEmail(req, authKey, body);
        const result = createCounterpartyPortal(store, body, actorEmail);
        return sendJson(res, 201, result);
      }

      const portalRevokeMatch = /^\/api\/portals\/([^/]+)\/revoke$/.exec(pathname);
      if (method === 'POST' && portalRevokeMatch) {
        requireRole(authKey, ['admin', 'legal_counsel']);
        const portalId = decodeURIComponent(portalRevokeMatch[1]);
        const body = await readJsonBody(req);
        const actorEmail = getActorEmail(req, authKey, body);
        const result = revokeCounterpartyPortal(store, portalId, actorEmail);
        return sendJson(res, 200, result);
      }

      // Ed25519 Certificates & JWKS Rotation
      if (method === 'GET' && pathname === '/api/certificates') {
        requireRole(authKey, ALL_ROLES);
        return sendJson(res, 200, {
          activeKid: store.state.signingKeys.activeKid,
          certificates: store.state.certificates
        });
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        requireRole(authKey, ALL_ROLES);
        const body = await readJsonBody(req);
        const jwks = buildJwks(store.state.signingKeys.keys);
        const check = verifyEd25519Certificate(body.token, jwks, body.expectedType || null);
        return sendJson(res, 200, check);
      }

      if (method === 'POST' && pathname === '/api/keys/rotate-signing') {
        requireRole(authKey, ['admin']);
        const body = await readJsonBody(req);
        const actorEmail = getActorEmail(req, authKey, body);
        const nextKey = store.rotateSigningKey(actorEmail);
        return sendJson(res, 200, {
          activeKid: nextKey.kid,
          jwks: buildJwks(store.state.signingKeys.keys)
        });
      }

      // Scoped RBAC API Keys
      if (method === 'GET' && pathname === '/api/keys') {
        requireRole(authKey, ['admin', 'auditor']);
        const keys = store.state.apiKeys.map((k) => ({
          id: k.id,
          label: k.label,
          role: k.role,
          prefix: k.prefix,
          active: k.active,
          createdBy: k.createdBy,
          createdAt: k.createdAt
        }));
        return sendJson(res, 200, { keys });
      }

      if (method === 'POST' && pathname === '/api/keys') {
        requireRole(authKey, ['admin']);
        const body = await readJsonBody(req);
        const actorEmail = getActorEmail(req, authKey, body);
        const created = store.registerApiKey({
          label: body.label,
          role: body.role || 'legal_counsel',
          createdBy: actorEmail
        });
        return sendJson(res, 201, {
          key: {
            id: created.record.id,
            label: created.record.label,
            role: created.record.role,
            prefix: created.record.prefix,
            active: created.record.active
          },
          rawKey: created.rawKey
        });
      }

      // Webhooks Management
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireRole(authKey, ['admin', 'legal_counsel', 'auditor']);
        const hooks = store.state.webhooks.map((w) => ({
          id: w.id,
          name: w.name,
          url: w.url,
          events: w.events,
          active: w.active,
          hasPreviousSecret: Boolean(w.previousSecret),
          createdAt: w.createdAt,
          rotatedAt: w.rotatedAt || null
        }));
        return sendJson(res, 200, { webhooks: hooks, deliveries: store.state.webhookDeliveries.slice(-50) });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requireRole(authKey, ['admin', 'legal_counsel']);
        const body = await readJsonBody(req);
        const actorEmail = getActorEmail(req, authKey, body);
        const hook = registerWebhook(store, body, { allowLocalTestWebhooks, actorEmail });
        return sendJson(res, 201, { webhook: hook });
      }

      const whRotateMatch = /^\/api\/webhooks\/([^/]+)\/rotate$/.exec(pathname);
      if (method === 'POST' && whRotateMatch) {
        requireRole(authKey, ['admin', 'legal_counsel']);
        const webhookId = decodeURIComponent(whRotateMatch[1]);
        const body = await readJsonBody(req);
        const actorEmail = getActorEmail(req, authKey, body);
        const rotated = rotateWebhookSecret(store, webhookId, actorEmail);
        return sendJson(res, 200, rotated);
      }

      const whTestMatch = /^\/api\/webhooks\/([^/]+)\/test$/.exec(pathname);
      if (method === 'POST' && whTestMatch) {
        requireRole(authKey, ['admin', 'legal_counsel']);
        const webhookId = decodeURIComponent(whTestMatch[1]);
        const deliveries = await dispatchWebhookEvent(
          store,
          'webhook.test',
          { message: 'ContractForge HMAC-SHA256 test ping' },
          { allowLocalTestWebhooks, targetWebhookId: webhookId }
        );
        return sendJson(res, 200, { deliveries });
      }

      // Exports (Raw UTF-8 BOM CSV, Printable A4 Board Pack HTML, Forensic Bundle JSON)
      if (method === 'GET' && pathname === '/api/exports/contracts.csv') {
        requireRole(authKey, ALL_ROLES);
        const buf = exportContractsCsv(store, urlObj.searchParams.get('asOfDate') || null);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="contractforge-contracts.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/obligations.csv') {
        requireRole(authKey, ALL_ROLES);
        const buf = exportObligationsCsv(store, urlObj.searchParams.get('asOfDate') || null);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="contractforge-obligations.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/renewals.csv') {
        requireRole(authKey, ALL_ROLES);
        const buf = exportRenewalsCsv(store, urlObj.searchParams.get('asOfDate') || null);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="contractforge-renewals.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/board-pack.html') {
        requireRole(authKey, ALL_ROLES);
        const html = exportBoardPackHtml(store, urlObj.searchParams.get('asOfDate') || null);
        return sendBuffer(res, 200, Buffer.from(html, 'utf8'), 'text/html; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/exports/forensic.json') {
        requireRole(authKey, ['admin', 'legal_counsel', 'auditor']);
        return sendJson(res, 200, exportForensicBundle(store, urlObj.searchParams.get('asOfDate') || null));
      }

      // Audit Chain Verification
      if (method === 'GET' && pathname === '/api/audit') {
        requireRole(authKey, ['admin', 'legal_counsel', 'finance_approver', 'auditor']);
        const verification = store.verifyAuditChain();
        return sendJson(res, 200, {
          verification,
          entries: store.state.auditLog.slice(-100)
        });
      }

      return sendJson(res, 404, { error: `Route ${method} ${pathname} not found`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      const code = err.code || 'INTERNAL_ERROR';
      return sendJson(res, status, {
        error: err.message || 'Internal server error',
        code,
        ...(err.details ? { details: err.details } : {})
      });
    }
  };

  const server = http.createServer(handleRequest);

  return {
    server,
    store,
    sseHub,
    seedInfo,
    start(port = 0, host = '127.0.0.1') {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => {
          const addr = server.address();
          resolve({
            host: addr.address,
            port: addr.port,
            baseUrl: `http://${addr.address}:${addr.port}`
          });
        });
      });
    },
    close() {
      return new Promise((resolve) => {
        sseHub.closeAll();
        if (typeof server.closeAllConnections === 'function') {
          server.closeAllConnections();
        }
        server.close(() => resolve());
      });
    }
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3045);
  const host = process.env.HOST || '127.0.0.1';
  const dataFile = process.env.CONTRACTFORGE_DATA || path.join(__dirname, '..', 'data', 'contractforge.json');
  const allowLocalTestWebhooks = process.env.ALLOW_LOCAL_WEBHOOKS === 'true';
  const instance = createContractForgeServer({ dataFile, seedDemo: true, allowLocalTestWebhooks });
  instance.start(port, host).then(({ baseUrl }) => {
    console.log(`ContractForge CLM & Obligation Radar running at ${baseUrl}`);
    if (instance.seedInfo) {
      console.log(`Demo Admin Key: ${instance.seedInfo.demoKeys.admin}`);
      console.log(`Demo Portal PIN: ${instance.seedInfo.demoPortalPin}`);
    }
  });
}

module.exports = { createContractForgeServer };
