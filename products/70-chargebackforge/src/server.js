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
  verifyCertificateWithJwks,
  verifyPortalToken,
  assertNoPrototypePollution,
  appendAudit,
  verifyAuditChain,
} = require('./security');
const {
  lookupReasonCode,
  listAllReasonCodes,
  evaluate3ds2LiabilityShift,
  evaluateDisputeRoi,
} = require('./network-engine');
const { recordHistoricalTransaction, evaluateVisaCe3 } = require('./ce3-engine');
const {
  ensureMid,
  registerMid,
  updateMidMonthlyStats,
  computeMidVampMetrics,
  processPreDisputeAlert,
  listAllVampMetrics,
} = require('./vamp-engine');
const {
  ingestDispute,
  attachEvidence,
  submitRepresentment,
  resolveDisputeOutcome,
  computeDisputeAnalytics,
} = require('./dispute-engine');
const {
  ensureVaultState,
  storeVaultArtifact,
  listVaultArtifacts,
  decryptVaultArtifact,
  setLegalHold,
  shredVaultArtifact,
  rotateVaultKek,
} = require('./vault-engine');
const {
  requestWaiver,
  approveWaiver,
  setProcessingFreeze,
  evaluateMidRiskGate,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalToken,
  getZeroLeakageAcquirerPortalView,
  addAcquirerPortalNote,
  createApiKey,
} = require('./governance-engine');
const { runRadarSweep } = require('./radar-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  dispatchEvent,
  replayDelivery,
} = require('./webhook-engine');
const {
  buildDisputesCsv,
  buildVampReportCsv,
  buildCe3MatchesCsv,
  buildAuditPackHtml,
  buildSingleDisputeEvidencePackHtml,
  buildForensicJson,
  buildPrometheusMetrics,
} = require('./exporters');
const { createDemoState, DEMO_KEYS } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 2 * 1024 * 1024;

const STRICT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'";

function setSecurityHeaders(res) {
  res.setHeader('Content-Security-Policy', STRICT_CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
}

function sendJson(res, status, data) {
  setSecurityHeaders(res);
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendText(res, status, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  setSecurityHeaders(res);
  const buf = Buffer.from(text, 'utf8');
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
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
        const err = new Error('Payload too large.');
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
      try {
        const parsed = JSON.parse(raw);
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(err);
        const parseErr = new Error('Invalid JSON request body.');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

function authenticateApiKey(state, req) {
  let rawKey = req.headers['x-api-key'];
  if (!rawKey && typeof req.headers.authorization === 'string' && req.headers.authorization.startsWith('Bearer ')) {
    const token = req.headers.authorization.slice(7).trim();
    if (!token.startsWith('CBAP1.')) {
      rawKey = token;
    }
  }
  if (!rawKey) return null;
  const hash = crypto.createHash('sha256').update(String(rawKey).trim()).digest('hex');
  const found = state.apiKeys.find((k) => k.active && k.keyHash === hash);
  if (!found) return null;
  return {
    id: found.id,
    name: found.name,
    role: found.role,
    merchantScopes: found.merchantScopes || ['*'],
  };
}

function requireRoles(actor, allowedRoles) {
  if (!actor) {
    const err = new Error('Authentication required. Provide X-API-Key header.');
    err.status = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  if (!allowedRoles.includes(actor.role)) {
    const err = new Error(`Role '${actor.role}' is not authorized for this operation.`);
    err.status = 403;
    err.code = 'FORBIDDEN_ROLE';
    throw err;
  }
}

function assertMerchantScope(actor, merchantId) {
  if (!merchantId || !actor) return;
  if (actor.merchantScopes.includes('*')) return;
  if (!actor.merchantScopes.includes(String(merchantId))) {
    const err = new Error(`API key is not scoped for merchant MID: ${merchantId}`);
    err.status = 403;
    err.code = 'MERCHANT_SCOPE_FORBIDDEN';
    throw err;
  }
}

function redactDisputeForObserver(d) {
  return {
    id: d.id,
    externalDisputeId: d.externalDisputeId,
    merchantId: d.merchantId,
    network: d.network,
    reasonCode: d.reasonCode,
    reasonCategory: d.reasonCategory,
    disputedAmountCents: d.disputedAmountCents,
    recoveredAmountCents: d.recoveredAmountCents,
    currency: d.currency,
    status: d.status,
    respondByAt: d.respondByAt,
    ce3Qualified: Boolean(d.ce3Result && d.ce3Result.qualified),
    liabilityShift: Boolean(d.threeDsShift && d.threeDsShift.liabilityShift),
    representmentCertId: d.representmentCertId,
  };
}

function serveStaticFile(res, fileName, contentType) {
  const fullPath = path.join(PUBLIC_DIR, fileName);
  if (!fs.existsSync(fullPath)) {
    return sendJson(res, 404, { code: 'NOT_FOUND', error: `Static asset missing: ${fileName}` });
  }
  const content = fs.readFileSync(fullPath, 'utf8');
  return sendText(res, 200, content, contentType);
}

function createChargebackForgeServer(options = {}) {
  const store = new AtomicStore(options.dataFile || process.env.CHARGEBACKFORGE_DATA_FILE || null);
  const sseHub = new SseHub();

  let state = store.load();
  if (!state) {
    state = createDemoState();
    store.save(state);
  }
  ensureVaultState(state);

  function persist() {
    store.save(state);
  }

  function emitEvent(eventType, payload) {
    sseHub.broadcast(eventType, payload);
    dispatchEvent(state, eventType, payload).catch(() => {
      // non-blocking webhook dispatch
    });
  }

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url, 'http://localhost');
      const pathname = urlObj.pathname;
      const method = req.method.toUpperCase();

      // Static frontend & portal assets
      if (method === 'GET' && pathname === '/') {
        return serveStaticFile(res, 'index.html', 'text/html; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/portal') {
        return serveStaticFile(res, 'portal.html', 'text/html; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/styles.css') {
        return serveStaticFile(res, 'styles.css', 'text/css; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/app.js') {
        return serveStaticFile(res, 'app.js', 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/portal.js') {
        return serveStaticFile(res, 'portal.js', 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/widget.js') {
        return serveStaticFile(res, 'widget.js', 'application/javascript; charset=utf-8');
      }

      // Public infrastructure & zero-leakage widget endpoints
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          product: 'ChargebackForge',
          version: state.version,
          mids: state.mids.length,
          disputes: state.disputes.length,
          globalFrozen: state.freeze.globalFrozen,
        });
      }
      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(state));
      }
      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, buildPrometheusMetrics(state), 'text/plain; version=0.0.4; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/api/public/widget') {
        const analytics = computeDisputeAnalytics(state);
        const vamps = listAllVampMetrics(state);
        const worstStatus = vamps.some((v) => v.overallStatus === 'CRITICAL_BREACH')
          ? 'CRITICAL_BREACH'
          : vamps.some((v) => v.overallStatus === 'WARNING')
            ? 'WARNING'
            : 'HEALTHY';
        return sendJson(res, 200, {
          product: 'ChargebackForge',
          workspaceName: state.workspaceName,
          vampPosture: worstStatus,
          winRateBps: analytics.winRateBps,
          ce3QualifiedCount: analytics.ce3QualifiedCount,
          preDisputeDeflectedCount: analytics.preDisputeDeflectedCount,
          monitoredMids: vamps.length,
        });
      }

      // Public Acquirer Portal auth & CBAP1-scoped endpoints
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const session = authenticatePortalInvite(state, body);
        persist();
        return sendJson(res, 200, session);
      }

      if (pathname === '/api/portal/view' && method === 'GET') {
        const auth = String(req.headers.authorization || '');
        const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
        const check = verifyPortalToken(state, token);
        if (!check.ok) {
          return sendJson(res, check.status, { code: check.code, error: 'Invalid or revoked portal token.' });
        }
        return sendJson(res, 200, getZeroLeakageAcquirerPortalView(state, check.payload));
      }

      const portalNoteMatch = pathname.match(/^\/api\/portal\/disputes\/([^/]+)\/notes$/);
      if (portalNoteMatch && method === 'POST') {
        const auth = String(req.headers.authorization || '');
        const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
        const check = verifyPortalToken(state, token);
        if (!check.ok) {
          return sendJson(res, check.status, { code: check.code, error: 'Invalid or revoked portal token.' });
        }
        const body = await readJsonBody(req);
        const entry = addAcquirerPortalNote(state, check.payload, decodeURIComponent(portalNoteMatch[1]), body);
        persist();
        emitEvent('portal.acquirer_note', { disputeId: decodeURIComponent(portalNoteMatch[1]), noteId: entry.id });
        return sendJson(res, 201, entry);
      }

      const portalPackMatch = pathname.match(/^\/api\/portal\/disputes\/([^/]+)\/evidence-pack\.html$/);
      if (portalPackMatch && method === 'GET') {
        const auth = String(req.headers.authorization || '');
        const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : urlObj.searchParams.get('token') || '';
        const check = verifyPortalToken(state, token);
        if (!check.ok) {
          return sendJson(res, check.status, { code: check.code, error: 'Invalid or revoked portal token.' });
        }
        const disputeId = decodeURIComponent(portalPackMatch[1]);
        const dispute = state.disputes.find(
          (d) => d.id === disputeId && d.merchantId === check.payload.merchantId
        );
        if (!dispute) {
          return sendJson(res, 404, { code: 'DISPUTE_NOT_FOUND', error: 'Dispute not found in portal scope.' });
        }
        return sendText(res, 200, buildSingleDisputeEvidencePackHtml(state, dispute), 'text/html; charset=utf-8');
      }

      // All remaining /api/* routes require RBAC API Key
      const actor = authenticateApiKey(state, req);

      if (method === 'GET' && pathname === '/api/events') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst', 'acquirer', 'observer']);
        setSecurityHeaders(res);
        return sseHub.subscribe(req, res);
      }

      if (method === 'GET' && pathname === '/api/overview') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst', 'acquirer', 'observer']);
        const analytics = computeDisputeAnalytics(state);
        const vamps = listAllVampMetrics(state).filter(
          (m) => actor.merchantScopes.includes('*') || actor.merchantScopes.includes(m.merchantId)
        );
        const gate = evaluateMidRiskGate(state, {});
        return sendJson(res, 200, {
          workspaceName: state.workspaceName,
          actor: { id: actor.id, name: actor.name, role: actor.role },
          analytics,
          vampMetrics: vamps,
          gateSummary: { decision: gate.decision, blockerCount: gate.blockerCount, warningCount: gate.warningCount },
          freeze: state.freeze,
          auditChain: verifyAuditChain(state),
          certificateCount: state.certificates.length,
        });
      }

      // Reason code catalog & network evaluators
      if (method === 'GET' && pathname === '/api/reason-codes') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst', 'acquirer', 'observer']);
        const net = urlObj.searchParams.get('network');
        const code = urlObj.searchParams.get('code');
        if (net && code) {
          return sendJson(res, 200, lookupReasonCode(net, code));
        }
        return sendJson(res, 200, { reasonCodes: listAllReasonCodes() });
      }

      if (method === 'POST' && pathname === '/api/network/evaluate-3ds2') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst', 'acquirer']);
        const body = await readJsonBody(req);
        return sendJson(res, 200, evaluate3ds2LiabilityShift(body));
      }

      if (method === 'POST' && pathname === '/api/network/evaluate-roi') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst']);
        const body = await readJsonBody(req);
        const meta = lookupReasonCode(body.network || 'VISA', body.reasonCode || '10.4');
        return sendJson(
          res,
          200,
          evaluateDisputeRoi({
            ...body,
            reasonMeta: meta,
          })
        );
      }

      // MIDs & VAMP / ECM Monitoring
      if (method === 'GET' && pathname === '/api/mids') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst', 'acquirer', 'observer']);
        const mids = state.mids
          .filter((m) => actor.merchantScopes.includes('*') || actor.merchantScopes.includes(m.merchantId))
          .map((m) => ({ ...m, vamp: computeMidVampMetrics(m) }));
        return sendJson(res, 200, { mids });
      }

      if (method === 'POST' && pathname === '/api/mids') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance']);
        const body = await readJsonBody(req);
        const mid = registerMid(state, body, actor);
        persist();
        emitEvent('mid.registered', { merchantId: mid.merchantId, dbaName: mid.dbaName });
        return sendJson(res, 201, { mid, vamp: computeMidVampMetrics(mid) });
      }

      const midVampMatch = pathname.match(/^\/api\/mids\/([^/]+)\/vamp$/);
      if (midVampMatch && method === 'GET') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst', 'acquirer', 'observer']);
        const merchantId = decodeURIComponent(midVampMatch[1]);
        assertMerchantScope(actor, merchantId);
        const mid = ensureMid(state, merchantId);
        return sendJson(res, 200, computeMidVampMetrics(mid));
      }
      if (midVampMatch && method === 'PATCH') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance']);
        const merchantId = decodeURIComponent(midVampMatch[1]);
        assertMerchantScope(actor, merchantId);
        const body = await readJsonBody(req);
        const updated = updateMidMonthlyStats(state, merchantId, body, actor);
        persist();
        if (updated.metrics.overallStatus === 'CRITICAL_BREACH') {
          emitEvent('vamp.breach', {
            merchantId,
            netVampRatioBps: updated.metrics.visa.netVampRatioBps,
            visaZone: updated.metrics.visa.zone,
          });
        }
        return sendJson(res, 200, updated);
      }

      // Pre-Dispute RDR / Ethoca Alerts
      if (method === 'GET' && pathname === '/api/pre-dispute-alerts') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst', 'acquirer', 'observer']);
        const alerts = state.preDisputeAlerts.filter(
          (a) => actor.merchantScopes.includes('*') || actor.merchantScopes.includes(a.merchantId)
        );
        return sendJson(res, 200, { alerts });
      }
      if (method === 'POST' && pathname === '/api/pre-dispute-alerts') {
        requireRoles(actor, ['admin', 'risk_manager', 'analyst']);
        const body = await readJsonBody(req);
        assertMerchantScope(actor, body.merchantId);
        const result = processPreDisputeAlert(state, body, actor);
        persist();
        emitEvent('pre_dispute.processed', {
          alertId: result.alert.id,
          merchantId: result.alert.merchantId,
          action: result.alert.action,
        });
        return sendJson(res, result.idempotentReplay ? 200 : 201, result);
      }

      // Historical Transactions & Visa CE 3.0 Engine
      if (method === 'GET' && pathname === '/api/transactions/history') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst', 'acquirer']);
        const merchantFilter = urlObj.searchParams.get('merchantId');
        const txs = state.historicalTransactions.filter(
          (t) =>
            (actor.merchantScopes.includes('*') || actor.merchantScopes.includes(t.merchantId)) &&
            (!merchantFilter || t.merchantId === merchantFilter)
        );
        return sendJson(res, 200, { transactions: txs });
      }
      if (method === 'POST' && pathname === '/api/transactions/history') {
        requireRoles(actor, ['admin', 'risk_manager', 'analyst']);
        const body = await readJsonBody(req);
        assertMerchantScope(actor, body.merchantId);
        const result = recordHistoricalTransaction(state, body, actor);
        persist();
        return sendJson(res, result.idempotentReplay ? 200 : 201, result);
      }
      if (method === 'POST' && pathname === '/api/ce3/evaluate') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst']);
        const body = await readJsonBody(req);
        assertMerchantScope(actor, body.merchantId);
        const result = evaluateVisaCe3(state, body, {
          issueCertificate: Boolean(body.issueCertificate),
          actor,
        });
        if (result.certificate) {
          persist();
          emitEvent('ce3.qualified', {
            merchantId: result.merchantId,
            certId: result.certificate.certId,
            sharedElements: result.sharedElements,
          });
        }
        return sendJson(res, 200, result);
      }
      if (method === 'GET' && pathname === '/api/ce3/matches') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst', 'acquirer', 'observer']);
        const matches = state.ce3Matches.filter(
          (m) => actor.merchantScopes.includes('*') || actor.merchantScopes.includes(m.merchantId)
        );
        return sendJson(res, 200, { matches });
      }

      // Disputes & Representment Studio
      if (method === 'GET' && pathname === '/api/disputes') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst', 'acquirer', 'observer']);
        const merchantFilter = urlObj.searchParams.get('merchantId');
        const statusFilter = urlObj.searchParams.get('status');
        let list = state.disputes.filter(
          (d) =>
            (actor.merchantScopes.includes('*') || actor.merchantScopes.includes(d.merchantId)) &&
            (!merchantFilter || d.merchantId === merchantFilter) &&
            (!statusFilter || d.status === statusFilter)
        );
        if (actor.role === 'observer') {
          list = list.map(redactDisputeForObserver);
        }
        return sendJson(res, 200, { disputes: list });
      }
      if (method === 'POST' && pathname === '/api/disputes') {
        requireRoles(actor, ['admin', 'risk_manager', 'analyst']);
        const body = await readJsonBody(req);
        assertMerchantScope(actor, body.merchantId);
        const result = ingestDispute(state, body, actor);
        persist();
        if (!result.idempotentReplay) {
          emitEvent('dispute.ingested', {
            disputeId: result.dispute.id,
            merchantId: result.dispute.merchantId,
            reasonCode: result.dispute.reasonCode,
            ce3Qualified: Boolean(result.dispute.ce3Result && result.dispute.ce3Result.qualified),
          });
        }
        return sendJson(res, result.idempotentReplay ? 200 : 201, result);
      }

      const disputeMatch = pathname.match(/^\/api\/disputes\/([^/]+)$/);
      if (disputeMatch && method === 'GET') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst', 'acquirer', 'observer']);
        const d = state.disputes.find((x) => x.id === decodeURIComponent(disputeMatch[1]));
        if (!d) return sendJson(res, 404, { code: 'DISPUTE_NOT_FOUND', error: 'Dispute not found.' });
        assertMerchantScope(actor, d.merchantId);
        return sendJson(res, 200, { dispute: actor.role === 'observer' ? redactDisputeForObserver(d) : d });
      }

      const evidenceMatch = pathname.match(/^\/api\/disputes\/([^/]+)\/evidence$/);
      if (evidenceMatch && method === 'POST') {
        requireRoles(actor, ['admin', 'risk_manager', 'analyst']);
        const disputeId = decodeURIComponent(evidenceMatch[1]);
        const d = state.disputes.find((x) => x.id === disputeId);
        if (d) assertMerchantScope(actor, d.merchantId);
        const body = await readJsonBody(req);
        const result = attachEvidence(state, disputeId, body, actor);
        persist();
        return sendJson(res, 201, result);
      }

      const submitMatch = pathname.match(/^\/api\/disputes\/([^/]+)\/submit$/);
      if (submitMatch && method === 'POST') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst']);
        const disputeId = decodeURIComponent(submitMatch[1]);
        const d = state.disputes.find((x) => x.id === disputeId);
        if (d) assertMerchantScope(actor, d.merchantId);
        const body = await readJsonBody(req);
        const result = submitRepresentment(state, disputeId, body, actor);
        persist();
        if (result.certificate) {
          emitEvent('dispute.submitted', {
            disputeId: result.dispute.id,
            certId: result.certificate.certId,
            merchantId: result.dispute.merchantId,
          });
        }
        return sendJson(res, 200, result);
      }

      const outcomeMatch = pathname.match(/^\/api\/disputes\/([^/]+)\/outcome$/);
      if (outcomeMatch && method === 'POST') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance']);
        const disputeId = decodeURIComponent(outcomeMatch[1]);
        const d = state.disputes.find((x) => x.id === disputeId);
        if (d) assertMerchantScope(actor, d.merchantId);
        const body = await readJsonBody(req);
        const updated = resolveDisputeOutcome(state, disputeId, body, actor);
        persist();
        emitEvent('dispute.outcome', {
          disputeId: updated.id,
          outcome: updated.outcome,
          recoveredAmountCents: updated.recoveredAmountCents,
        });
        return sendJson(res, 200, { dispute: updated });
      }

      const ce3RescanMatch = pathname.match(/^\/api\/disputes\/([^/]+)\/ce3-rescan$/);
      if (ce3RescanMatch && method === 'POST') {
        requireRoles(actor, ['admin', 'risk_manager', 'analyst']);
        const disputeId = decodeURIComponent(ce3RescanMatch[1]);
        const d = state.disputes.find((x) => x.id === disputeId);
        if (!d) return sendJson(res, 404, { code: 'DISPUTE_NOT_FOUND', error: 'Dispute not found.' });
        assertMerchantScope(actor, d.merchantId);
        const ce3 = evaluateVisaCe3(state, d, { issueCertificate: true, actor });
        d.ce3Result = {
          qualified: ce3.qualified,
          sharedElements: ce3.sharedElements,
          qualifyingTransactions: ce3.qualifyingTransactions,
          reasons: ce3.reasons,
          certId: ce3.certificate ? ce3.certificate.certId : null,
          evaluatedAt: ce3.evaluatedAt,
        };
        if (ce3.qualified && !d.evidenceItems.some((e) => e.type === 'CE3_HISTORICAL_LINK')) {
          attachEvidence(
            state,
            d.id,
            {
              type: 'CE3_HISTORICAL_LINK',
              summary: `Visa CE 3.0 qualified via ${ce3.qualifyingTransactions.length} txns sharing [${ce3.sharedElements.join(', ')}]`,
              sha256: ce3.certificate ? ce3.certificate.payloadSha256 : undefined,
            },
            actor
          );
        }
        persist();
        return sendJson(res, 200, { dispute: d, ce3 });
      }

      // Encrypted Cardholder Evidence Vault (AES-256-GCM AAD)
      if (method === 'GET' && pathname === '/api/vault/artifacts') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst']);
        return sendJson(res, 200, {
          activeKekId: state.vault.activeKekId,
          artifacts: listVaultArtifacts(state),
        });
      }
      if (method === 'POST' && pathname === '/api/vault/artifacts') {
        requireRoles(actor, ['admin', 'risk_manager', 'analyst']);
        const body = await readJsonBody(req);
        const meta = storeVaultArtifact(state, body, actor);
        persist();
        return sendJson(res, 201, { artifact: meta });
      }
      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/decrypt$/);
      if (vaultDecryptMatch && method === 'POST') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance']);
        const body = await readJsonBody(req);
        const decrypted = decryptVaultArtifact(state, decodeURIComponent(vaultDecryptMatch[1]), body, actor);
        persist();
        return sendJson(res, 200, { artifact: decrypted });
      }
      const vaultHoldMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/legal-hold$/);
      if (vaultHoldMatch && method === 'POST') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance']);
        const body = await readJsonBody(req);
        const updated = setLegalHold(state, decodeURIComponent(vaultHoldMatch[1]), body, actor);
        persist();
        return sendJson(res, 200, { artifact: updated });
      }
      const vaultDeleteMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)$/);
      if (vaultDeleteMatch && method === 'DELETE') {
        requireRoles(actor, ['admin', 'risk_manager']);
        const body = await readJsonBody(req);
        const shredded = shredVaultArtifact(state, decodeURIComponent(vaultDeleteMatch[1]), body, actor);
        persist();
        return sendJson(res, 200, { artifact: shredded });
      }
      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        requireRoles(actor, ['admin']);
        const rotated = rotateVaultKek(state, actor);
        persist();
        return sendJson(res, 200, rotated);
      }

      // Governance: Waivers, Freeze, Gate, Radar, Portal Invites, JWKS Rotation
      if (method === 'GET' && pathname === '/api/waivers') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst', 'acquirer', 'observer']);
        return sendJson(res, 200, { waivers: state.waivers });
      }
      if (method === 'POST' && pathname === '/api/waivers') {
        requireRoles(actor, ['admin', 'risk_manager', 'analyst']);
        const body = await readJsonBody(req);
        assertMerchantScope(actor, body.merchantId);
        const waiver = requestWaiver(state, body, actor);
        persist();
        return sendJson(res, 201, { waiver });
      }
      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (waiverApproveMatch && method === 'POST') {
        requireRoles(actor, ['admin', 'finance', 'risk_manager']);
        const body = await readJsonBody(req);
        const result = approveWaiver(state, decodeURIComponent(waiverApproveMatch[1]), body, actor);
        persist();
        emitEvent('waiver.approved', { waiverId: result.waiver.id, certId: result.certificate.certId });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/freeze') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance']);
        const body = await readJsonBody(req);
        const result = setProcessingFreeze(state, body, actor);
        persist();
        emitEvent('freeze.updated', result);
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/gate/evaluate') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst', 'acquirer', 'observer']);
        const body = await readJsonBody(req);
        if (body.merchantId) assertMerchantScope(actor, body.merchantId);
        const gate = evaluateMidRiskGate(state, body);
        return sendJson(res, 200, gate);
      }

      if (method === 'POST' && pathname === '/api/radar/sweep') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance']);
        const body = await readJsonBody(req);
        const result = runRadarSweep(state, actor, body);
        persist();
        emitEvent('radar.sweep', {
          certId: result.postureCertificate.certId,
          newAlertCount: result.alerts.length,
        });
        return sendJson(res, 200, result);
      }

      if (method === 'GET' && pathname === '/api/portal/invites') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance']);
        const sanitized = state.portalInvites.map((i) => ({
          id: i.id,
          merchantId: i.merchantId,
          acquirerName: i.acquirerName,
          acquirerEmail: i.acquirerEmail,
          active: i.active,
          expiresAt: i.expiresAt,
          createdAt: i.createdAt,
          lastSessionJti: i.lastSessionJti,
        }));
        return sendJson(res, 200, { invites: sanitized });
      }
      if (method === 'POST' && pathname === '/api/portal/invites') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance']);
        const body = await readJsonBody(req);
        const invite = createPortalInvite(state, body, actor);
        persist();
        return sendJson(res, 201, { invite });
      }
      if (method === 'POST' && pathname === '/api/portal/revoke') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance']);
        const body = await readJsonBody(req);
        const revoked = revokePortalToken(state, body, actor);
        persist();
        return sendJson(res, 200, revoked);
      }

      // Certificates & JWKS Rotation
      if (method === 'GET' && pathname === '/api/certificates') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst', 'acquirer', 'observer']);
        return sendJson(res, 200, { certificates: state.certificates });
      }
      const certMatch = pathname.match(/^\/api\/certificates\/([^/]+)$/);
      if (certMatch && method === 'GET') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst', 'acquirer', 'observer']);
        const cert = state.certificates.find((c) => c.certId === decodeURIComponent(certMatch[1]));
        if (!cert) return sendJson(res, 404, { code: 'CERT_NOT_FOUND', error: 'Certificate not found.' });
        return sendJson(res, 200, {
          certificate: cert,
          verification: verifyCertificateWithJwks(cert, getJwks(state)),
        });
      }
      if (method === 'POST' && pathname === '/api/jwks/rotate') {
        requireRoles(actor, ['admin']);
        const nextKey = rotateSigningKeys(state);
        appendAudit(state, {
          actor,
          action: 'SIGNING_KEY_ROTATED',
          resourceType: 'jwks',
          resourceId: nextKey.kid,
          details: { activeKid: nextKey.kid, totalKeys: state.signingKeys.length },
        });
        persist();
        return sendJson(res, 200, { activeKid: nextKey.kid, jwks: getJwks(state) });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance']);
        const list = state.webhooks.map((w) => ({
          id: w.id,
          url: w.url,
          events: w.events,
          description: w.description,
          active: w.active,
          hasPreviousSecret: Boolean(w.previousSecret),
          createdAt: w.createdAt,
        }));
        return sendJson(res, 200, { webhooks: list });
      }
      if (method === 'POST' && pathname === '/api/webhooks') {
        requireRoles(actor, ['admin', 'risk_manager']);
        const body = await readJsonBody(req);
        const wh = registerWebhook(state, body, actor);
        persist();
        return sendJson(res, 201, { webhook: wh });
      }
      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (whRotateMatch && method === 'POST') {
        requireRoles(actor, ['admin', 'risk_manager']);
        const rotated = rotateWebhookSecret(state, decodeURIComponent(whRotateMatch[1]), actor);
        persist();
        return sendJson(res, 200, rotated);
      }
      if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance']);
        return sendJson(res, 200, { deliveries: state.webhookDeliveries.slice(-50).reverse() });
      }
      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (whReplayMatch && method === 'POST') {
        requireRoles(actor, ['admin', 'risk_manager']);
        const replayed = await replayDelivery(state, decodeURIComponent(whReplayMatch[1]), actor);
        persist();
        return sendJson(res, 200, { delivery: replayed });
      }

      // Audit Chain & Scoped API Keys
      if (method === 'GET' && pathname === '/api/audit') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'acquirer', 'observer']);
        const limit = Math.min(200, Math.max(1, Number(urlObj.searchParams.get('limit')) || 50));
        return sendJson(res, 200, {
          entries: state.auditLog.slice(-limit).reverse(),
          verification: verifyAuditChain(state),
        });
      }
      if (method === 'GET' && pathname === '/api/audit/verify') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'acquirer', 'observer']);
        return sendJson(res, 200, verifyAuditChain(state));
      }
      if (method === 'GET' && pathname === '/api/api-keys') {
        requireRoles(actor, ['admin']);
        const keys = state.apiKeys.map((k) => ({
          id: k.id,
          name: k.name,
          role: k.role,
          prefix: k.prefix,
          merchantScopes: k.merchantScopes,
          active: k.active,
          createdAt: k.createdAt,
        }));
        return sendJson(res, 200, { apiKeys: keys });
      }
      if (method === 'POST' && pathname === '/api/api-keys') {
        requireRoles(actor, ['admin']);
        const body = await readJsonBody(req);
        const created = createApiKey(state, body, actor);
        persist();
        return sendJson(res, 201, { apiKey: created });
      }

      // Exporters (Raw UTF-8 BOM CSVs, Printable A4 HTML, Forensic JSON)
      if (method === 'GET' && pathname === '/api/exports/disputes.csv') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst', 'acquirer']);
        return sendText(res, 200, buildDisputesCsv(state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="chargebackforge-disputes.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/vamp-report.csv') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst', 'acquirer']);
        return sendText(res, 200, buildVampReportCsv(state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="chargebackforge-vamp-report.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/ce3-matches.csv') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst', 'acquirer']);
        return sendText(res, 200, buildCe3MatchesCsv(state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="chargebackforge-ce3-matches.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/audit-pack.html') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'acquirer']);
        return sendText(res, 200, buildAuditPackHtml(state), 'text/html; charset=utf-8');
      }
      const singlePackMatch = pathname.match(/^\/api\/exports\/disputes\/([^/]+)\/evidence-pack\.html$/);
      if (singlePackMatch && method === 'GET') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance', 'analyst', 'acquirer']);
        const d = state.disputes.find((x) => x.id === decodeURIComponent(singlePackMatch[1]));
        if (!d) return sendJson(res, 404, { code: 'DISPUTE_NOT_FOUND', error: 'Dispute not found.' });
        assertMerchantScope(actor, d.merchantId);
        return sendText(res, 200, buildSingleDisputeEvidencePackHtml(state, d), 'text/html; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/api/exports/forensic.json') {
        requireRoles(actor, ['admin', 'risk_manager', 'finance']);
        return sendJson(res, 200, buildForensicJson(state));
      }

      return sendJson(res, 404, { code: 'ROUTE_NOT_FOUND', error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      const status = err.status || 500;
      const code = err.code || 'INTERNAL_ERROR';
      return sendJson(res, status, {
        code,
        error: err.message || 'Internal server error.',
        ...(err.details ? { details: err.details } : {}),
      });
    }
  });

  function shutdown() {
    sseHub.closeAll();
    if (typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
    return new Promise((resolve) => {
      server.close(() => resolve());
    });
  }

  return {
    server,
    getState: () => state,
    persist,
    shutdown,
    DEMO_KEYS,
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4070);
  const host = process.env.HOST || '127.0.0.1';
  const instance = createChargebackForgeServer();
  instance.server.listen(port, host, () => {
    console.log(`ChargebackForge Studio listening on http://${host}:${port}`);
    console.log(`Demo Admin Key: ${DEMO_KEYS.admin}`);
  });
}

module.exports = {
  createChargebackForgeServer,
  DEMO_KEYS,
};
