'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const {
  assertNoPrototypePollution,
  hasPermission,
  canAccessCdeScope,
  securityHeaders,
  getJwks,
  rotateSigningKeys,
  verifyCertificateOffline,
  verifyPortalToken,
  verifyAuditChain,
  appendAudit,
} = require('./security');
const {
  validatePan,
  validateMid,
  validateAcquirerBin,
  scanForCardholderData,
  classifyPciScope,
  compileAocDossier,
} = require('./pci-engine');
const {
  getCdeOrThrow,
  createCde,
  updateControl,
  createPaymentPage,
  monitorPaymentPage,
  attestPaymentPage,
  recordAsvOrPentestScan,
  attestScan,
  createTra,
  approveTra,
  closeTraRemediation,
  createTpsp,
  attestTpsp,
  createWaiver,
  approveWaiver,
  evaluatePciGate,
  certifyAoc,
  setAcquirerFreeze,
  runPostureRadar,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalAccess,
  buildZeroLeakagePortalView,
  submitPortalRfi,
} = require('./compliance-engine');
const {
  storeVaultDocument,
  sanitizeVaultMeta,
  decryptVaultDocument,
  rotateVaultKek,
  setLegalHold,
  shredVaultDocument,
} = require('./vault-engine');
const {
  createWebhookEndpoint,
  rotateWebhookSecret,
  dispatchEvent,
  replayDelivery,
} = require('./webhook-engine');
const {
  exportControlsCsv,
  exportPaymentPagesCsv,
  exportScansCsv,
  exportTrasCsv,
  exportTpspsCsv,
  renderA4DossierHtml,
  renderPrometheusMetrics,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    ...securityHeaders(),
    ...extraHeaders,
  });
  res.end(body);
}

function sendText(res, status, contentType, text, extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': Buffer.byteLength(text, 'utf8'),
    ...securityHeaders(),
    ...extraHeaders,
  });
  res.end(text);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > 2 * 1024 * 1024) {
        const err = new Error('Request payload exceeds 2MB limit');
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
        const parsed = JSON.parse(raw);
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(err);
        const parseErr = new Error('Invalid JSON payload');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, filename) {
  const safeName = path.basename(filename);
  const fullPath = path.join(PUBLIC_DIR, safeName);
  if (!fs.existsSync(fullPath)) {
    return sendJson(res, 404, { error: 'Static asset not found', code: 'NOT_FOUND' });
  }
  const ext = path.extname(safeName).toLowerCase();
  const content = fs.readFileSync(fullPath, 'utf8');
  return sendText(res, 200, MIME_TYPES[ext] || 'text/plain; charset=utf-8', content);
}

function createApp(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'pciforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  function authenticate(req, urlObj) {
    const state = store.getState();
    const apiKey = req.headers['x-api-key'] || urlObj.searchParams.get('apiKey') || '';
    const actor = state.apiKeys && state.apiKeys[String(apiKey)];
    if (!actor) {
      const err = new Error('Valid X-API-Key header required');
      err.status = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    return actor;
  }

  function requirePerm(actor, permission) {
    if (!hasPermission(actor.role, permission)) {
      const err = new Error(`Role "${actor.role}" lacks permission "${permission}"`);
      err.status = 403;
      err.code = 'FORBIDDEN';
      throw err;
    }
  }

  function authenticatePortal(req) {
    const authHeader = String(req.headers.authorization || '');
    const token = authHeader.startsWith('Bearer ')
      ? authHeader.slice(7).trim()
      : String(req.headers['x-portal-token'] || '').trim();
    const res = verifyPortalToken(store.getState(), token);
    if (!res.valid) {
      const err = new Error(`External QSA/Acquirer Portal authentication failed (${res.code})`);
      err.status = 401;
      err.code = res.code;
      throw err;
    }
    return res.payload;
  }

  async function emitAndDispatch(eventName, payload, cdeScope = 'ALL') {
    sseHub.broadcast(eventName, payload, cdeScope);
    await dispatchEvent(store.getState(), eventName, payload, { allowLoopback: allowLoopbackWebhooks });
    store.save();
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // Public Health, JWKS, Static UI & Shadow-DOM Widget Routes
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          ok: true,
          product: 'PCIForge',
          standard: 'PCI-DSS v4.0.1 (March 2025 Mandates)',
          timestamp: new Date().toISOString(),
        });
      }
      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(store.getState()));
      }
      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', renderPrometheusMetrics(store.getState()));
      }
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStaticFile(res, 'portal.html');
      }
      if (method === 'GET' && (pathname === '/styles.css' || pathname === '/app.js' || pathname === '/portal.js' || pathname === '/widget.js')) {
        return serveStaticFile(res, pathname.slice(1));
      }

      // Public Posture Summary for 1-Line Shadow-DOM Widget (Zero-Leakage Public Status Only)
      const widgetMatch = pathname.match(/^\/api\/public\/widget\/([^/]+)$/);
      if (method === 'GET' && widgetMatch) {
        const state = store.getState();
        const cde = (state.cdes || []).find((c) => c.id === widgetMatch[1]);
        if (!cde) return sendJson(res, 404, { error: 'CDE not found', code: 'CDE_NOT_FOUND' });
        const gate = evaluatePciGate(state, cde.id, { role: 'ADMIN', cdeScope: 'ALL' });
        return sendJson(res, 200, {
          cdeId: cde.id,
          cdeName: cde.name,
          level: cde.classification.level,
          validationInstrument: cde.classification.validationInstrument,
          aocStatus: cde.aocStatus,
          decision: gate.decision,
          readinessPct: gate.readinessPct,
          march2025Pct: gate.march2025Pct,
          evaluatedAt: gate.evaluatedAt,
        });
      }

      // Public External QSA / Acquiring-Bank Portal Auth & Scoped Endpoints
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const session = store.mutate((st) => authenticatePortalInvite(st, body.inviteId, body.pin));
        return sendJson(res, 200, session);
      }
      if (method === 'GET' && pathname === '/api/portal/view') {
        const claims = authenticatePortal(req);
        const view = buildZeroLeakagePortalView(store.getState(), claims);
        return sendJson(res, 200, view);
      }
      if (method === 'POST' && pathname === '/api/portal/rfis') {
        const claims = authenticatePortal(req);
        const body = await readJsonBody(req);
        const rfi = store.mutate((st) => submitPortalRfi(st, claims, body));
        await emitAndDispatch('portal.rfi.submitted', { rfiId: rfi.id, cdeId: rfi.cdeId, requirementRef: rfi.requirementRef }, claims.cdeScope);
        return sendJson(res, 201, rfi);
      }

      // Utility Validators (Accessible with valid API key)
      if (method === 'POST' && pathname === '/api/tools/validate-pan') {
        authenticate(req, urlObj);
        const body = await readJsonBody(req);
        return sendJson(res, 200, validatePan(body.pan));
      }
      if (method === 'POST' && pathname === '/api/tools/validate-mid') {
        authenticate(req, urlObj);
        const body = await readJsonBody(req);
        return sendJson(res, 200, {
          mid: validateMid(body.mid),
          acquirerBin: body.acquirerBin ? validateAcquirerBin(body.acquirerBin) : null,
        });
      }
      if (method === 'POST' && pathname === '/api/tools/scan-chd') {
        authenticate(req, urlObj);
        const body = await readJsonBody(req);
        return sendJson(res, 200, scanForCardholderData(body.text));
      }
      if (method === 'POST' && pathname === '/api/tools/classify-scope') {
        authenticate(req, urlObj);
        const body = await readJsonBody(req);
        return sendJson(res, 200, classifyPciScope(body));
      }
      if (method === 'POST' && pathname === '/api/certificates/verify') {
        authenticate(req, urlObj);
        const body = await readJsonBody(req);
        return sendJson(
          res,
          200,
          verifyCertificateOffline(body.certificate, body.expectedPrefix || null, getJwks(store.getState()))
        );
      }

      // Live SSE Stream
      if (method === 'GET' && pathname === '/api/events') {
        const actor = authenticate(req, urlObj);
        requirePerm(actor, 'overview:read');
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
          ...securityHeaders(),
        });
        sseHub.addClient(res, actor);
        return;
      }

      // Authenticated API Routes
      const actor = authenticate(req, urlObj);

      // Overview Dashboard
      if (method === 'GET' && pathname === '/api/overview') {
        requirePerm(actor, 'overview:read');
        const state = store.getState();
        const visibleCdes = (state.cdes || []).filter((c) => canAccessCdeScope(actor, c.cdeScope));
        const visibleIds = new Set(visibleCdes.map((c) => c.id));
        const controls = (state.controls || []).filter((c) => visibleIds.has(c.cdeId));
        const pages = (state.paymentPages || []).filter((p) => visibleIds.has(p.cdeId));
        const scans = (state.scans || []).filter((s) => visibleIds.has(s.cdeId));
        const tras = (state.tras || []).filter((t) => visibleIds.has(t.cdeId));
        const tpsps = (state.tpsps || []).filter((t) => visibleIds.has(t.cdeId));
        const gates = visibleCdes.map((c) => evaluatePciGate(state, c.id, actor));

        return sendJson(res, 200, {
          actor: { id: actor.id, name: actor.name, role: actor.role, cdeScope: actor.cdeScope },
          governance: state.governance,
          kpis: {
            totalCdes: visibleCdes.length,
            passingGates: gates.filter((g) => g.decision === 'PASS').length,
            blockedGates: gates.filter((g) => g.decision === 'BLOCK').length,
            totalControls: controls.length,
            metControls: controls.filter((c) => c.status === 'IN_PLACE' || c.status === 'NOT_APPLICABLE').length,
            monitoredPages: pages.length,
            tamperAlerts: pages.filter((p) => p.lastEvaluation && p.lastEvaluation.status === 'TAMPER_ALERT').length,
            asvPassing: scans.filter((s) => s.evaluation && s.evaluation.passed).length,
            asvFailing: scans.filter((s) => s.evaluation && !s.evaluation.passed).length,
            approvedTras: tras.filter((t) => t.status === 'APPROVED').length,
            compliantTpsps: tpsps.filter((t) => t.compliance && t.compliance.compliant).length,
          },
          gates,
          auditChain: verifyAuditChain(state.auditLog),
        });
      }

      // CDEs
      if (method === 'GET' && pathname === '/api/cdes') {
        requirePerm(actor, 'cdes:read');
        const state = store.getState();
        const list = (state.cdes || [])
          .filter((c) => canAccessCdeScope(actor, c.cdeScope))
          .map((c) => ({ ...c, gate: evaluatePciGate(state, c.id, actor) }));
        return sendJson(res, 200, { cdes: list });
      }
      if (method === 'POST' && pathname === '/api/cdes') {
        requirePerm(actor, 'cdes:write');
        const body = await readJsonBody(req);
        const cde = store.mutate((st) => createCde(st, body, actor));
        await emitAndDispatch('cde.created', { cdeId: cde.id, level: cde.classification.level }, cde.cdeScope);
        return sendJson(res, 201, cde);
      }

      const cdeGateMatch = pathname.match(/^\/api\/cdes\/([^/]+)\/pci-gate$/);
      if (method === 'GET' && cdeGateMatch) {
        requirePerm(actor, 'cdes:read');
        const gate = evaluatePciGate(store.getState(), cdeGateMatch[1], actor);
        return sendJson(res, 200, gate);
      }

      const cdeAocDossierMatch = pathname.match(/^\/api\/cdes\/([^/]+)\/aoc-dossier$/);
      if (method === 'GET' && cdeAocDossierMatch) {
        requirePerm(actor, 'cdes:read');
        const state = store.getState();
        const cde = getCdeOrThrow(state, cdeAocDossierMatch[1], actor);
        const dossier = compileAocDossier(
          cde,
          (state.controls || []).filter((c) => c.cdeId === cde.id),
          (state.paymentPages || []).filter((p) => p.cdeId === cde.id),
          (state.scans || []).filter((s) => s.cdeId === cde.id),
          (state.tras || []).filter((t) => t.cdeId === cde.id),
          (state.tpsps || []).filter((t) => t.cdeId === cde.id),
          (state.waivers || []).filter((w) => w.cdeId === cde.id)
        );
        return sendJson(res, 200, dossier);
      }

      const cdeCertifyMatch = pathname.match(/^\/api\/cdes\/([^/]+)\/certify-aoc$/);
      if (method === 'POST' && cdeCertifyMatch) {
        requirePerm(actor, 'aoc:certify');
        const result = store.mutate((st) => certifyAoc(st, cdeCertifyMatch[1], actor));
        await emitAndDispatch('aoc.certified', { cdeId: result.cde.id, kid: result.certificate.kid }, result.cde.cdeScope);
        return sendJson(res, 200, result);
      }

      // Controls
      if (method === 'GET' && pathname === '/api/controls') {
        requirePerm(actor, 'controls:read');
        const cdeFilter = urlObj.searchParams.get('cdeId');
        const list = (store.getState().controls || []).filter(
          (c) => canAccessCdeScope(actor, c.cdeScope) && (!cdeFilter || c.cdeId === cdeFilter)
        );
        return sendJson(res, 200, { controls: list });
      }
      const ctlMatch = pathname.match(/^\/api\/controls\/([^/]+)$/);
      if (method === 'PATCH' && ctlMatch) {
        requirePerm(actor, 'controls:write');
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => updateControl(st, ctlMatch[1], body, actor));
        await emitAndDispatch('control.updated', { controlId: updated.id, reqId: updated.reqId, status: updated.status }, updated.cdeScope);
        return sendJson(res, 200, updated);
      }

      // Payment Pages (Req. 6.4.3 / 11.6.1)
      if (method === 'GET' && pathname === '/api/payment-pages') {
        requirePerm(actor, 'pages:read');
        const cdeFilter = urlObj.searchParams.get('cdeId');
        const list = (store.getState().paymentPages || []).filter(
          (p) => canAccessCdeScope(actor, p.cdeScope) && (!cdeFilter || p.cdeId === cdeFilter)
        );
        return sendJson(res, 200, { paymentPages: list });
      }
      if (method === 'POST' && pathname === '/api/payment-pages') {
        requirePerm(actor, 'pages:write');
        const body = await readJsonBody(req);
        const page = store.mutate((st) => createPaymentPage(st, body, actor));
        await emitAndDispatch('payment_page.registered', { pageId: page.id, status: page.status }, page.cdeScope);
        return sendJson(res, 201, page);
      }
      const pageMonitorMatch = pathname.match(/^\/api\/payment-pages\/([^/]+)\/monitor$/);
      if (method === 'POST' && pageMonitorMatch) {
        requirePerm(actor, 'pages:write');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => monitorPaymentPage(st, pageMonitorMatch[1], body, actor));
        const ev = result.evaluation.compliant ? 'payment_page.verified' : 'payment_page.tamper_alert';
        await emitAndDispatch(ev, { pageId: result.page.id, status: result.evaluation.status, alertCount: result.evaluation.alertCount }, result.page.cdeScope);
        return sendJson(res, 200, result);
      }
      const pageAttestMatch = pathname.match(/^\/api\/payment-pages\/([^/]+)\/attest$/);
      if (method === 'POST' && pageAttestMatch) {
        requirePerm(actor, 'pages:attest');
        const result = store.mutate((st) => attestPaymentPage(st, pageAttestMatch[1], actor));
        await emitAndDispatch('payment_page.attested', { pageId: result.page.id, kid: result.certificate.kid }, result.page.cdeScope);
        return sendJson(res, 200, result);
      }

      // Quarterly ASV & Pentest Scans
      if (method === 'GET' && pathname === '/api/scans') {
        requirePerm(actor, 'scans:read');
        const cdeFilter = urlObj.searchParams.get('cdeId');
        const list = (store.getState().scans || []).filter(
          (s) => canAccessCdeScope(actor, s.cdeScope) && (!cdeFilter || s.cdeId === cdeFilter)
        );
        return sendJson(res, 200, { scans: list });
      }
      if (method === 'POST' && pathname === '/api/scans') {
        requirePerm(actor, 'scans:write');
        const body = await readJsonBody(req);
        const scan = store.mutate((st) => recordAsvOrPentestScan(st, body, actor));
        await emitAndDispatch('scan.recorded', { scanId: scan.id, status: scan.status, maxCvss: scan.evaluation.maxCvss }, scan.cdeScope);
        return sendJson(res, 201, scan);
      }
      const scanAttestMatch = pathname.match(/^\/api\/scans\/([^/]+)\/attest$/);
      if (method === 'POST' && scanAttestMatch) {
        requirePerm(actor, 'scans:attest');
        const result = store.mutate((st) => attestScan(st, scanAttestMatch[1], actor));
        await emitAndDispatch('scan.attested', { scanId: result.scan.id, kid: result.certificate.kid }, result.scan.cdeScope);
        return sendJson(res, 200, result);
      }

      // Req. 12.3.1 Targeted Risk Analyses (TRA)
      if (method === 'GET' && pathname === '/api/tras') {
        requirePerm(actor, 'tras:read');
        const cdeFilter = urlObj.searchParams.get('cdeId');
        const list = (store.getState().tras || []).filter(
          (t) => canAccessCdeScope(actor, t.cdeScope) && (!cdeFilter || t.cdeId === cdeFilter)
        );
        return sendJson(res, 200, { tras: list });
      }
      if (method === 'POST' && pathname === '/api/tras') {
        requirePerm(actor, 'tras:write');
        const body = await readJsonBody(req);
        const tra = store.mutate((st) => createTra(st, body, actor));
        await emitAndDispatch('tra.created', { traId: tra.id, tier: tra.scoring.tier }, tra.cdeScope);
        return sendJson(res, 201, tra);
      }
      const traApproveMatch = pathname.match(/^\/api\/tras\/([^/]+)\/approve$/);
      if (method === 'POST' && traApproveMatch) {
        requirePerm(actor, 'tras:approve');
        const result = store.mutate((st) => approveTra(st, traApproveMatch[1], actor));
        await emitAndDispatch('tra.approved', { traId: result.tra.id, kid: result.certificate.kid }, result.tra.cdeScope);
        return sendJson(res, 200, result);
      }
      const traCloseMatch = pathname.match(/^\/api\/tras\/([^/]+)\/close-remediation$/);
      if (method === 'POST' && traCloseMatch) {
        requirePerm(actor, 'tras:approve');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => closeTraRemediation(st, traCloseMatch[1], body, actor));
        await emitAndDispatch('tra.remediation_closed', { traId: result.tra.id, kid: result.certificate.kid }, result.tra.cdeScope);
        return sendJson(res, 200, result);
      }

      // Req. 12.8 Third-Party Service Providers (TPSPs)
      if (method === 'GET' && pathname === '/api/tpsps') {
        requirePerm(actor, 'tpsps:read');
        const cdeFilter = urlObj.searchParams.get('cdeId');
        const list = (store.getState().tpsps || []).filter(
          (t) => canAccessCdeScope(actor, t.cdeScope) && (!cdeFilter || t.cdeId === cdeFilter)
        );
        return sendJson(res, 200, { tpsps: list });
      }
      if (method === 'POST' && pathname === '/api/tpsps') {
        requirePerm(actor, 'tpsps:write');
        const body = await readJsonBody(req);
        const tpsp = store.mutate((st) => createTpsp(st, body, actor));
        await emitAndDispatch('tpsp.registered', { tpspId: tpsp.id, compliant: tpsp.compliance.compliant }, tpsp.cdeScope);
        return sendJson(res, 201, tpsp);
      }
      const tpspAttestMatch = pathname.match(/^\/api\/tpsps\/([^/]+)\/attest$/);
      if (method === 'POST' && tpspAttestMatch) {
        requirePerm(actor, 'tpsps:attest');
        const result = store.mutate((st) => attestTpsp(st, tpspAttestMatch[1], actor));
        await emitAndDispatch('tpsp.attested', { tpspId: result.tpsp.id, kid: result.certificate.kid }, result.tpsp.cdeScope);
        return sendJson(res, 200, result);
      }

      // Compensating Control Waivers (Non-Waivable Statutory Guard)
      if (method === 'GET' && pathname === '/api/waivers') {
        requirePerm(actor, 'waivers:read');
        const list = (store.getState().waivers || []).filter((w) => canAccessCdeScope(actor, w.cdeScope));
        return sendJson(res, 200, { waivers: list });
      }
      if (method === 'POST' && pathname === '/api/waivers') {
        requirePerm(actor, 'waivers:write');
        const body = await readJsonBody(req);
        const waiver = store.mutate((st) => createWaiver(st, body, actor));
        await emitAndDispatch('waiver.requested', { waiverId: waiver.id, reqId: waiver.reqId }, waiver.cdeScope);
        return sendJson(res, 201, waiver);
      }
      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        requirePerm(actor, 'waivers:approve');
        const result = store.mutate((st) => approveWaiver(st, waiverApproveMatch[1], actor));
        await emitAndDispatch('waiver.approved', { waiverId: result.waiver.id, kid: result.certificate.kid }, result.waiver.cdeScope);
        return sendJson(res, 200, result);
      }

      // Governance: Acquirer Freeze, Posture Radar, Signing Key Rotation
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        requirePerm(actor, 'governance:freeze');
        const body = await readJsonBody(req);
        const freeze = store.mutate((st) => setAcquirerFreeze(st, body.active, body.reason, actor));
        await emitAndDispatch('governance.freeze_updated', freeze, 'ALL');
        return sendJson(res, 200, freeze);
      }
      if (method === 'POST' && pathname === '/api/radar/run') {
        requirePerm(actor, 'radar:run');
        const body = await readJsonBody(req);
        const snapshot = store.mutate((st) => runPostureRadar(st, actor, { force: Boolean(body.force) }));
        await emitAndDispatch('radar.completed', { radarId: snapshot.id, passingCdes: snapshot.passingCdes, blockedCdes: snapshot.blockedCdes }, 'ALL');
        return sendJson(res, 200, snapshot);
      }
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        requirePerm(actor, 'keys:rotate');
        const result = store.mutate((st) => {
          const rot = rotateSigningKeys(st);
          appendAudit(st, 'SIGNING_KEY_ROTATED', actor, { activeKid: rot.activeKid });
          return rot;
        });
        return sendJson(res, 200, result);
      }

      // 7-Year AES-256-GCM QSA Evidence Vault
      if (method === 'GET' && pathname === '/api/vault/documents') {
        requirePerm(actor, 'vault:read');
        const vault = store.getState().vault || { documents: [], kekVersion: 1 };
        const docs = (vault.documents || [])
          .filter((d) => canAccessCdeScope(actor, d.cdeScope))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, { kekVersion: vault.kekVersion, documents: docs });
      }
      if (method === 'POST' && pathname === '/api/vault/documents') {
        requirePerm(actor, 'vault:write');
        const body = await readJsonBody(req);
        if (body.cdeId && body.cdeId !== 'GLOBAL') {
          const cde = getCdeOrThrow(store.getState(), body.cdeId, actor);
          body.cdeScope = cde.cdeScope;
        }
        const meta = store.mutate((st) => storeVaultDocument(st, body, actor));
        return sendJson(res, 201, meta);
      }
      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        requirePerm(actor, 'vault:rotate');
        const resRot = store.mutate((st) => rotateVaultKek(st, actor));
        return sendJson(res, 200, resRot);
      }
      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/decrypt$/);
      if (method === 'GET' && vaultDecryptMatch) {
        requirePerm(actor, 'vault:decrypt');
        const state = store.getState();
        const found = ((state.vault && state.vault.documents) || []).find((d) => d.id === vaultDecryptMatch[1]);
        if (found && !canAccessCdeScope(actor, found.cdeScope)) {
          return sendJson(res, 403, { error: 'CDE scope forbidden', code: 'CDE_SCOPE_FORBIDDEN' });
        }
        const plain = store.mutate((st) => decryptVaultDocument(st, vaultDecryptMatch[1], actor));
        return sendJson(res, 200, plain);
      }
      const vaultHoldMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        requirePerm(actor, 'vault:hold');
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => setLegalHold(st, vaultHoldMatch[1], body.legalHold, body.reason, actor));
        return sendJson(res, 200, updated);
      }
      const vaultShredMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        requirePerm(actor, 'vault:shred');
        const body = await readJsonBody(req);
        const shredded = store.mutate((st) =>
          shredVaultDocument(st, vaultShredMatch[1], actor, { bypassRetention: Boolean(body.bypassRetention) })
        );
        return sendJson(res, 200, shredded);
      }

      // Portal Admin Management
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requirePerm(actor, 'portal:admin');
        const list = (store.getState().portalInvites || [])
          .filter((i) => canAccessCdeScope(actor, i.cdeScope))
          .map(({ pinHash, ...safe }) => safe);
        return sendJson(res, 200, { invites: list });
      }
      if (method === 'POST' && pathname === '/api/portal/invites') {
        requirePerm(actor, 'portal:admin');
        const body = await readJsonBody(req);
        const invite = store.mutate((st) => createPortalInvite(st, body, actor));
        return sendJson(res, 201, invite);
      }
      if (method === 'POST' && pathname === '/api/portal/revoke') {
        requirePerm(actor, 'portal:admin');
        const body = await readJsonBody(req);
        const rev = store.mutate((st) => revokePortalAccess(st, body, actor));
        return sendJson(res, 200, rev);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requirePerm(actor, 'webhooks:read');
        const state = store.getState();
        return sendJson(res, 200, {
          webhooks: state.webhooks || [],
          deliveries: state.webhookDeliveries || [],
        });
      }
      if (method === 'POST' && pathname === '/api/webhooks') {
        requirePerm(actor, 'webhooks:write');
        const body = await readJsonBody(req);
        const ep = store.mutate((st) =>
          createWebhookEndpoint(st, body, actor, { allowLoopback: allowLoopbackWebhooks })
        );
        return sendJson(res, 201, ep);
      }
      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        requirePerm(actor, 'webhooks:write');
        const body = await readJsonBody(req);
        const rot = store.mutate((st) => rotateWebhookSecret(st, whRotateMatch[1], actor, body.graceSeconds));
        return sendJson(res, 200, rot);
      }
      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requirePerm(actor, 'webhooks:write');
        const delivery = await replayDelivery(store.getState(), whReplayMatch[1], actor, {
          allowLoopback: allowLoopbackWebhooks,
        });
        store.save();
        return sendJson(res, 200, delivery);
      }

      // CSV & A4 HTML Exports
      if (method === 'GET' && pathname === '/api/exports/controls.csv') {
        requirePerm(actor, 'exports:read');
        const list = (store.getState().controls || []).filter((c) => canAccessCdeScope(actor, c.cdeScope));
        return sendText(res, 200, 'text/csv; charset=utf-8', exportControlsCsv(list), {
          'Content-Disposition': 'attachment; filename="pciforge-controls.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/payment-pages.csv') {
        requirePerm(actor, 'exports:read');
        const list = (store.getState().paymentPages || []).filter((p) => canAccessCdeScope(actor, p.cdeScope));
        return sendText(res, 200, 'text/csv; charset=utf-8', exportPaymentPagesCsv(list), {
          'Content-Disposition': 'attachment; filename="pciforge-payment-pages.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/scans.csv') {
        requirePerm(actor, 'exports:read');
        const list = (store.getState().scans || []).filter((s) => canAccessCdeScope(actor, s.cdeScope));
        return sendText(res, 200, 'text/csv; charset=utf-8', exportScansCsv(list), {
          'Content-Disposition': 'attachment; filename="pciforge-asv-scans.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/tras.csv') {
        requirePerm(actor, 'exports:read');
        const list = (store.getState().tras || []).filter((t) => canAccessCdeScope(actor, t.cdeScope));
        return sendText(res, 200, 'text/csv; charset=utf-8', exportTrasCsv(list), {
          'Content-Disposition': 'attachment; filename="pciforge-tras.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/tpsps.csv') {
        requirePerm(actor, 'exports:read');
        const list = (store.getState().tpsps || []).filter((t) => canAccessCdeScope(actor, t.cdeScope));
        return sendText(res, 200, 'text/csv; charset=utf-8', exportTpspsCsv(list), {
          'Content-Disposition': 'attachment; filename="pciforge-tpsps.csv"',
        });
      }
      const dossierHtmlMatch = pathname.match(/^\/api\/exports\/([^/]+)\/dossier\.html$/);
      if (method === 'GET' && dossierHtmlMatch) {
        requirePerm(actor, 'exports:read');
        const state = store.getState();
        const cde = getCdeOrThrow(state, dossierHtmlMatch[1], actor);
        return sendText(res, 200, 'text/html; charset=utf-8', renderA4DossierHtml(state, cde));
      }

      // Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        requirePerm(actor, 'audit:read');
        const state = store.getState();
        const entries = (state.auditLog || []).filter((e) => canAccessCdeScope(actor, e.cdeScope));
        return sendJson(res, 200, {
          verification: verifyAuditChain(state.auditLog),
          entries: entries.slice(-100).reverse(),
        });
      }

      return sendJson(res, 404, { error: `Route ${method} ${pathname} not found`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      const body = {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
      };
      if (err.details !== undefined) body.details = err.details;
      return sendJson(res, status, body);
    }
  });

  function close() {
    sseHub.closeAll();
    return new Promise((resolve) => server.close(() => resolve()));
  }

  return { server, store, sseHub, close };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3104);
  const host = process.env.HOST || '127.0.0.1';
  const app = createApp({
    dataFile: process.env.PCIFORGE_DATA_FILE,
    allowLoopbackWebhooks: process.env.ALLOW_LOOPBACK_WEBHOOKS === '1',
  });
  app.server.listen(port, host, () => {
    console.log(`PCIForge v1.0.0 listening on http://${host}:${port}`);
  });
}

module.exports = { createApp };
