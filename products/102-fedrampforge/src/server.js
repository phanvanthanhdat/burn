'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const {
  assertNoPrototypePollution,
  hasPermission,
  canAccessAgency,
  securityHeaders,
  getJwks,
  rotateSigningKeys,
  verifyCertificateOffline,
  verifyPortalToken,
  verifyAuditChain,
  appendAudit,
} = require('./security');
const {
  FEDRAMP_BASELINES,
  NIST_800_53_FAMILIES,
  NIST_800_53_CATALOG,
  validateFedRampPackageId,
  validate3paoAccreditation,
  categorizeFips199,
  evaluatePackageControls,
  evaluatePoamSla,
  evaluateFipsModule,
  evaluateMonthlyScanHealth,
  compileOscalConMonJson,
} = require('./fedramp-engine');
const {
  findPackageOrThrow,
  registerPackage,
  updateControlState,
  certifyPackageAto,
  recordMonthlyScan,
  attestMonthlyConMonPack,
  createPoamItem,
  closePoamItem,
  createDeviationRequest,
  approveDeviationRequest,
  createSignificantChangeRequest,
  approveSignificantChangeRequest,
  registerCryptoModule,
  attestCryptoModule,
  createWaiver,
  approveWaiver,
  toggleGlobalFreeze,
  evaluateFedRampGate,
  runPostureRadar,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalInvite,
  getScopedPortalSummary,
  submitPortalRfi,
  computeOverview,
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
  exportPoamsCsv,
  exportCryptoCsv,
  exportAuditCsv,
  exportConMonPackHtml,
  exportPrometheusMetrics,
} = require('./exporters');
const { createInitialState } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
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

function sendText(res, status, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  const buf = Buffer.from(text, 'utf8');
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...securityHeaders(),
    ...extraHeaders,
  });
  res.end(buf);
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error('Payload too large');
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
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(err);
        const e = new Error('Invalid JSON payload');
        e.status = 400;
        e.code = 'INVALID_JSON';
        reject(e);
      }
    });
    req.on('error', reject);
  });
}

function serveStatic(res, filePath) {
  if (!fs.existsSync(filePath)) {
    sendJson(res, 404, { error: 'Not Found', code: 'NOT_FOUND' });
    return;
  }
  const ext = path.extname(filePath).toLowerCase();
  const body = fs.readFileSync(filePath);
  const headers = {
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'Content-Length': body.length,
    ...securityHeaders(),
  };
  if (path.basename(filePath) === 'widget.js') {
    headers['Access-Control-Allow-Origin'] = '*';
    headers['Cross-Origin-Resource-Policy'] = 'cross-origin';
  }
  res.writeHead(200, headers);
  res.end(body);
}

function createServer(options = {}) {
  const dataFile =
    options.dataFile !== undefined
      ? options.dataFile
      : path.join(__dirname, '..', 'data', 'fedrampforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  function authenticateApiKey(req, urlObj) {
    const key =
      req.headers['x-api-key'] ||
      (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
        ? req.headers.authorization.slice(7).trim()
        : null) ||
      urlObj.searchParams.get('apiKey');
    if (!key) return null;
    const state = store.getState();
    return (state.apiKeys && state.apiKeys[key]) || null;
  }

  function requireAuth(req, res, urlObj, permission) {
    const actor = authenticateApiKey(req, urlObj);
    if (!actor) {
      sendJson(res, 401, { error: 'Valid X-API-Key required', code: 'UNAUTHORIZED' });
      return null;
    }
    if (permission && !hasPermission(actor.role, permission)) {
      sendJson(res, 403, {
        error: `Role ${actor.role} lacks permission ${permission}`,
        code: 'FORBIDDEN',
      });
      return null;
    }
    return actor;
  }

  async function notifyEvent(eventName, payload, agencyScope = 'ALL') {
    sseHub.broadcast(eventName, payload, agencyScope);
    const deliveries = await dispatchEvent(store.getState(), eventName, payload, {
      allowLoopback: allowLoopbackWebhooks,
    });
    if (deliveries.length > 0) store.save();
    return deliveries;
  }

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url, 'http://localhost');
      const pathname = urlObj.pathname;
      const method = req.method.toUpperCase();

      // Static UI & Assets
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStatic(res, path.join(PUBLIC_DIR, 'index.html'));
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStatic(res, path.join(PUBLIC_DIR, 'portal.html'));
      }
      if (
        method === 'GET' &&
        (pathname === '/styles.css' || pathname === '/app.js' || pathname === '/portal.js' || pathname === '/widget.js')
      ) {
        return serveStatic(res, path.join(PUBLIC_DIR, pathname.slice(1)));
      }

      // Public Health, JWKS, Metrics & Widget Posture
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, { ok: true, product: 'FedRAMPForge', version: '1.0.0', ts: new Date().toISOString() });
      }
      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(store.getState()));
      }
      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, exportPrometheusMetrics(store.getState()), 'text/plain; version=0.0.4; charset=utf-8');
      }
      const pubPostureMatch = pathname.match(/^\/api\/public\/posture\/([^/]+)$/);
      if (method === 'GET' && pubPostureMatch) {
        const pkgId = decodeURIComponent(pubPostureMatch[1]);
        const gate = evaluateFedRampGate(store.getState(), pkgId);
        return sendJson(
          res,
          200,
          {
            packageId: gate.packageId,
            fedrampId: gate.fedrampId,
            name: gate.name,
            impactLevel: gate.impactLevel,
            decision: gate.decision,
            readinessPct: gate.readinessPct,
            ksiPassPct: gate.ksiPassPct,
            evaluatedAt: gate.evaluatedAt,
          },
          { 'Access-Control-Allow-Origin': '*' }
        );
      }

      // Public Certificate Offline Verify Utility
      if (method === 'POST' && pathname === '/api/verify-certificate') {
        const body = await readJsonBody(req);
        const result = verifyCertificateOffline(body.certificate, body.expectedPrefix || null, getJwks(store.getState()));
        return sendJson(res, result.valid ? 200 : 400, result);
      }

      // External Zero-Leakage 3PAO / Agency AO Portal Auth & Endpoints
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const session = store.mutate((st) => authenticatePortalInvite(st, body.inviteId, body.pin));
        return sendJson(res, 200, session);
      }
      if (pathname === '/api/portal/summary' && method === 'GET') {
        const token = req.headers['x-portal-token'] || urlObj.searchParams.get('token');
        const verified = verifyPortalToken(store.getState(), token);
        if (!verified.valid) {
          return sendJson(res, 401, { error: 'Unauthorized portal session', code: verified.code });
        }
        return sendJson(res, 200, getScopedPortalSummary(store.getState(), verified.payload));
      }
      if (pathname === '/api/portal/rfis' && method === 'POST') {
        const token = req.headers['x-portal-token'];
        const verified = verifyPortalToken(store.getState(), token);
        if (!verified.valid) {
          return sendJson(res, 401, { error: 'Unauthorized portal session', code: verified.code });
        }
        const body = await readJsonBody(req);
        const rfi = store.mutate((st) => submitPortalRfi(st, verified.payload, body));
        await notifyEvent('portal.rfi_submitted', rfi, rfi.agencyCode);
        return sendJson(res, 201, rfi);
      }

      // SSE Stream
      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, res, urlObj, 'overview:read');
        if (!actor) return;
        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
          ...securityHeaders(),
        });
        sseHub.addClient(res, actor);
        return;
      }

      // Overview & Catalogs
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, res, urlObj, 'overview:read');
        if (!actor) return;
        return sendJson(res, 200, computeOverview(store.getState(), actor));
      }
      if (method === 'GET' && pathname === '/api/catalog') {
        const actor = requireAuth(req, res, urlObj, 'controls:read');
        if (!actor) return;
        return sendJson(res, 200, {
          baselines: FEDRAMP_BASELINES,
          families: NIST_800_53_FAMILIES,
          controls: NIST_800_53_CATALOG,
        });
      }
      if (method === 'POST' && pathname === '/api/tools/validate') {
        const actor = requireAuth(req, res, urlObj, 'packages:read');
        if (!actor) return;
        const body = await readJsonBody(req);
        const out = {};
        if (body.fedrampId !== undefined) out.fedrampId = validateFedRampPackageId(body.fedrampId);
        if (body.threePaoAccreditation !== undefined) out.threePaoAccreditation = validate3paoAccreditation(body.threePaoAccreditation);
        if (body.fips199 !== undefined) out.fips199 = categorizeFips199(body.fips199);
        if (body.poamSla !== undefined) out.poamSla = evaluatePoamSla(body.poamSla);
        if (body.fipsModule !== undefined) out.fipsModule = evaluateFipsModule(body.fipsModule);
        return sendJson(res, 200, out);
      }

      // Packages & Controls
      if (method === 'GET' && pathname === '/api/packages') {
        const actor = requireAuth(req, res, urlObj, 'packages:read');
        if (!actor) return;
        const pkgs = (store.getState().packages || [])
          .filter((p) => canAccessAgency(actor, p.agencyCode))
          .map((p) => ({
            ...p,
            gate: evaluateFedRampGate(store.getState(), p.id, actor),
          }));
        return sendJson(res, 200, { packages: pkgs });
      }
      if (method === 'POST' && pathname === '/api/packages') {
        const actor = requireAuth(req, res, urlObj, 'packages:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const result = store.mutate((st) => registerPackage(st, body, actor));
        await notifyEvent('package.registered', result.package, result.package.agencyCode);
        return sendJson(res, 201, result);
      }

      const pkgControlsMatch = pathname.match(/^\/api\/packages\/([^/]+)\/controls$/);
      if (method === 'GET' && pkgControlsMatch) {
        const actor = requireAuth(req, res, urlObj, 'controls:read');
        if (!actor) return;
        const pkgId = decodeURIComponent(pkgControlsMatch[1]);
        const pkg = findPackageOrThrow(store.getState(), pkgId, actor);
        const evalResult = evaluatePackageControls(pkg, (store.getState().controlStates || {})[pkg.id] || {});
        return sendJson(res, 200, { packageId: pkg.id, fedrampId: pkg.fedrampId, ...evalResult });
      }

      const pkgControlUpdateMatch = pathname.match(/^\/api\/packages\/([^/]+)\/controls\/([^/]+)$/);
      if (method === 'PUT' && pkgControlUpdateMatch) {
        const actor = requireAuth(req, res, urlObj, 'controls:write');
        if (!actor) return;
        const pkgId = decodeURIComponent(pkgControlUpdateMatch[1]);
        const ctrlId = decodeURIComponent(pkgControlUpdateMatch[2]);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => updateControlState(st, pkgId, ctrlId, body, actor));
        await notifyEvent('control.updated', updated);
        return sendJson(res, 200, updated);
      }

      const pkgAtoMatch = pathname.match(/^\/api\/packages\/([^/]+)\/certify-ato$/);
      if (method === 'POST' && pkgAtoMatch) {
        const actor = requireAuth(req, res, urlObj, 'packages:certify');
        if (!actor) return;
        const pkgId = decodeURIComponent(pkgAtoMatch[1]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => certifyPackageAto(st, pkgId, body, actor));
        await notifyEvent('package.ato_certified', { packageId: result.package.id, fedrampId: result.package.fedrampId }, result.package.agencyCode);
        return sendJson(res, 200, result);
      }

      const pkgConMonMatch = pathname.match(/^\/api\/packages\/([^/]+)\/attest-conmon$/);
      if (method === 'POST' && pkgConMonMatch) {
        const actor = requireAuth(req, res, urlObj, 'conmon:attest');
        if (!actor) return;
        const pkgId = decodeURIComponent(pkgConMonMatch[1]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => attestMonthlyConMonPack(st, pkgId, body, actor));
        await notifyEvent('conmon.attested', { packageId: result.package.id, oscalSha256: result.oscalSha256 }, result.package.agencyCode);
        return sendJson(res, 200, result);
      }

      const pkgOscalMatch = pathname.match(/^\/api\/packages\/([^/]+)\/oscal-conmon$/);
      if (method === 'GET' && pkgOscalMatch) {
        const actor = requireAuth(req, res, urlObj, 'packages:read');
        if (!actor) return;
        const pkgId = decodeURIComponent(pkgOscalMatch[1]);
        const st = store.getState();
        const pkg = findPackageOrThrow(st, pkgId, actor);
        const ctrl = evaluatePackageControls(pkg, (st.controlStates || {})[pkg.id] || {});
        const poams = (st.poams || []).filter((p) => p.packageId === pkg.id);
        const devs = (st.deviations || []).filter((d) => d.packageId === pkg.id);
        const scans = (st.scans || []).filter((s) => s.packageId === pkg.id);
        const cryptos = (st.cryptoModules || []).filter((c) => c.packageId === pkg.id);
        return sendJson(res, 200, compileOscalConMonJson(pkg, ctrl, poams, devs, scans, cryptos));
      }

      const pkgGateMatch = pathname.match(/^\/api\/packages\/([^/]+)\/fedramp-gate$/);
      if (method === 'GET' && pkgGateMatch) {
        const actor = requireAuth(req, res, urlObj, 'packages:read');
        if (!actor) return;
        const pkgId = decodeURIComponent(pkgGateMatch[1]);
        return sendJson(res, 200, evaluateFedRampGate(store.getState(), pkgId, actor));
      }

      // Monthly ConMon Scans
      if (method === 'GET' && pathname === '/api/scans') {
        const actor = requireAuth(req, res, urlObj, 'scans:read');
        if (!actor) return;
        const pkgFilter = urlObj.searchParams.get('packageId');
        const scans = (store.getState().scans || []).filter(
          (s) => canAccessAgency(actor, s.agencyCode) && (!pkgFilter || s.packageId === pkgFilter)
        );
        const health = pkgFilter ? evaluateMonthlyScanHealth(scans) : null;
        return sendJson(res, 200, { scans, health });
      }
      if (method === 'POST' && pathname === '/api/scans') {
        const actor = requireAuth(req, res, urlObj, 'scans:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const scan = store.mutate((st) => recordMonthlyScan(st, body, actor));
        await notifyEvent('conmon.scan_recorded', scan, scan.agencyCode);
        return sendJson(res, 201, scan);
      }

      // POA&Ms & Deviation Requests
      if (method === 'GET' && pathname === '/api/poams') {
        const actor = requireAuth(req, res, urlObj, 'poams:read');
        if (!actor) return;
        const pkgFilter = urlObj.searchParams.get('packageId');
        const poams = (store.getState().poams || []).filter(
          (p) => canAccessAgency(actor, p.agencyCode) && (!pkgFilter || p.packageId === pkgFilter)
        );
        return sendJson(res, 200, { poams });
      }
      if (method === 'POST' && pathname === '/api/poams') {
        const actor = requireAuth(req, res, urlObj, 'poams:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const poam = store.mutate((st) => createPoamItem(st, body, actor));
        await notifyEvent('poam.created', poam, poam.agencyCode);
        return sendJson(res, 201, poam);
      }
      const poamCloseMatch = pathname.match(/^\/api\/poams\/([^/]+)\/close$/);
      if (method === 'POST' && poamCloseMatch) {
        const actor = requireAuth(req, res, urlObj, 'poams:close');
        if (!actor) return;
        const poamId = decodeURIComponent(poamCloseMatch[1]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => closePoamItem(st, poamId, body, actor));
        await notifyEvent('poam.closed', result.poam, result.poam.agencyCode);
        return sendJson(res, 200, result);
      }

      if (method === 'GET' && pathname === '/api/deviations') {
        const actor = requireAuth(req, res, urlObj, 'deviations:read');
        if (!actor) return;
        const deviations = (store.getState().deviations || []).filter((d) => canAccessAgency(actor, d.agencyCode));
        return sendJson(res, 200, { deviations });
      }
      if (method === 'POST' && pathname === '/api/deviations') {
        const actor = requireAuth(req, res, urlObj, 'deviations:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const dr = store.mutate((st) => createDeviationRequest(st, body, actor));
        await notifyEvent('deviation.created', dr, dr.agencyCode);
        return sendJson(res, 201, dr);
      }
      const drApproveMatch = pathname.match(/^\/api\/deviations\/([^/]+)\/approve$/);
      if (method === 'POST' && drApproveMatch) {
        const actor = requireAuth(req, res, urlObj, 'deviations:approve');
        if (!actor) return;
        const drId = decodeURIComponent(drApproveMatch[1]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => approveDeviationRequest(st, drId, body, actor));
        await notifyEvent('deviation.approved', result.deviation, result.deviation.agencyCode);
        return sendJson(res, 200, result);
      }

      // Significant Change Requests (SCR)
      if (method === 'GET' && pathname === '/api/scrs') {
        const actor = requireAuth(req, res, urlObj, 'scrs:read');
        if (!actor) return;
        const scrs = (store.getState().scrs || []).filter((s) => canAccessAgency(actor, s.agencyCode));
        return sendJson(res, 200, { scrs });
      }
      if (method === 'POST' && pathname === '/api/scrs') {
        const actor = requireAuth(req, res, urlObj, 'scrs:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const scr = store.mutate((st) => createSignificantChangeRequest(st, body, actor));
        await notifyEvent('scr.created', scr, scr.agencyCode);
        return sendJson(res, 201, scr);
      }
      const scrApproveMatch = pathname.match(/^\/api\/scrs\/([^/]+)\/approve$/);
      if (method === 'POST' && scrApproveMatch) {
        const actor = requireAuth(req, res, urlObj, 'scrs:approve');
        if (!actor) return;
        const scrId = decodeURIComponent(scrApproveMatch[1]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => approveSignificantChangeRequest(st, scrId, body, actor));
        await notifyEvent('scr.approved', result.scr, result.scr.agencyCode);
        return sendJson(res, 200, result);
      }

      // FIPS 140-3 Cryptographic Module Inventory
      if (method === 'GET' && pathname === '/api/crypto') {
        const actor = requireAuth(req, res, urlObj, 'crypto:read');
        if (!actor) return;
        const modules = (store.getState().cryptoModules || []).filter((c) => canAccessAgency(actor, c.agencyCode));
        return sendJson(res, 200, { modules });
      }
      if (method === 'POST' && pathname === '/api/crypto') {
        const actor = requireAuth(req, res, urlObj, 'crypto:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const mod = store.mutate((st) => registerCryptoModule(st, body, actor));
        await notifyEvent('crypto.registered', mod, mod.agencyCode);
        return sendJson(res, 201, mod);
      }
      const cryptoAttestMatch = pathname.match(/^\/api\/crypto\/([^/]+)\/attest$/);
      if (method === 'POST' && cryptoAttestMatch) {
        const actor = requireAuth(req, res, urlObj, 'crypto:attest');
        if (!actor) return;
        const cryptoId = decodeURIComponent(cryptoAttestMatch[1]);
        const result = store.mutate((st) => attestCryptoModule(st, cryptoId, actor));
        await notifyEvent('crypto.attested', result.cryptoModule, result.cryptoModule.agencyCode);
        return sendJson(res, 200, result);
      }

      // Waivers, Governance Freeze, Posture Radar & Key Rotation
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, res, urlObj, 'waivers:read');
        if (!actor) return;
        const waivers = (store.getState().waivers || []).filter((w) => canAccessAgency(actor, w.agencyCode));
        return sendJson(res, 200, { waivers });
      }
      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, res, urlObj, 'waivers:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const waiver = store.mutate((st) => createWaiver(st, body, actor));
        return sendJson(res, 201, waiver);
      }
      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        const actor = requireAuth(req, res, urlObj, 'waivers:approve');
        if (!actor) return;
        const waiverId = decodeURIComponent(waiverApproveMatch[1]);
        const result = store.mutate((st) => approveWaiver(st, waiverId, actor));
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, res, urlObj, 'governance:freeze');
        if (!actor) return;
        const body = await readJsonBody(req);
        const freeze = store.mutate((st) => toggleGlobalFreeze(st, body.active, body.reason, actor));
        await notifyEvent('governance.freeze_updated', freeze);
        return sendJson(res, 200, freeze);
      }
      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, res, urlObj, 'radar:run');
        if (!actor) return;
        const body = await readJsonBody(req);
        const result = store.mutate((st) => runPostureRadar(st, actor, { force: Boolean(body.force) }));
        await notifyEvent('radar.executed', { totalPackages: result.totalPackages, passing: result.passing });
        return sendJson(res, 200, result);
      }
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, res, urlObj, 'keys:rotate');
        if (!actor) return;
        const rotated = store.mutate((st) => {
          const r = rotateSigningKeys(st);
          appendAudit(st, 'SIGNING_KEY_ROTATED', actor, { activeKid: r.activeKid, totalKeys: r.totalKeys });
          return r;
        });
        return sendJson(res, 200, rotated);
      }

      // AES-256-GCM 7-Year Evidence Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, res, urlObj, 'vault:read');
        if (!actor) return;
        const vault = store.getState().vault || { kekVersion: 1, documents: [] };
        const docs = vault.documents.filter((d) => canAccessAgency(actor, d.agencyCode)).map(sanitizeVaultMeta);
        return sendJson(res, 200, { kekVersion: vault.kekVersion, documents: docs });
      }
      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, res, urlObj, 'vault:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        let agencyCode = body.agencyCode;
        if (body.packageId && body.packageId !== 'GLOBAL') {
          const pkg = findPackageOrThrow(store.getState(), body.packageId, actor);
          agencyCode = pkg.agencyCode;
        } else if (agencyCode && !canAccessAgency(actor, agencyCode)) {
          return sendJson(res, 403, { error: 'Agency scope forbidden', code: 'AGENCY_SCOPE_FORBIDDEN' });
        }
        const meta = store.mutate((st) => storeVaultDocument(st, { ...body, agencyCode: agencyCode || actor.agencyScope }, actor));
        return sendJson(res, 201, meta);
      }
      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, res, urlObj, 'vault:rotate');
        if (!actor) return;
        const resRot = store.mutate((st) => rotateVaultKek(st, actor));
        return sendJson(res, 200, resRot);
      }
      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        const actor = requireAuth(req, res, urlObj, 'vault:decrypt');
        if (!actor) return;
        const docId = decodeURIComponent(vaultDecryptMatch[1]);
        const target = ((store.getState().vault && store.getState().vault.documents) || []).find((d) => d.id === docId);
        if (target && !canAccessAgency(actor, target.agencyCode)) {
          return sendJson(res, 403, { error: 'Agency scope forbidden', code: 'AGENCY_SCOPE_FORBIDDEN' });
        }
        const doc = store.mutate((st) => decryptVaultDocument(st, docId, actor));
        return sendJson(res, 200, doc);
      }
      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, res, urlObj, 'vault:hold');
        if (!actor) return;
        const docId = decodeURIComponent(vaultHoldMatch[1]);
        const target = ((store.getState().vault && store.getState().vault.documents) || []).find((d) => d.id === docId);
        if (target && !canAccessAgency(actor, target.agencyCode)) {
          return sendJson(res, 403, { error: 'Agency scope forbidden', code: 'AGENCY_SCOPE_FORBIDDEN' });
        }
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => setLegalHold(st, docId, body.legalHold, body.reason, actor));
        return sendJson(res, 200, updated);
      }
      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, res, urlObj, 'vault:shred');
        if (!actor) return;
        const docId = decodeURIComponent(vaultShredMatch[1]);
        const target = ((store.getState().vault && store.getState().vault.documents) || []).find((d) => d.id === docId);
        if (target && !canAccessAgency(actor, target.agencyCode)) {
          return sendJson(res, 403, { error: 'Agency scope forbidden', code: 'AGENCY_SCOPE_FORBIDDEN' });
        }
        const body = await readJsonBody(req);
        const shredded = store.mutate((st) => shredVaultDocument(st, docId, actor, { bypassRetention: Boolean(body.bypassRetention) }));
        return sendJson(res, 200, shredded);
      }

      // External Portal Admin Invites
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, res, urlObj, 'portal:admin');
        if (!actor) return;
        const invites = (store.getState().portalInvites || [])
          .filter((i) => canAccessAgency(actor, i.agencyCode))
          .map(({ pinHash, ...safe }) => safe);
        const rfis = (store.getState().portalRfis || []).filter((r) => canAccessAgency(actor, r.agencyCode));
        return sendJson(res, 200, { invites, rfis });
      }
      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, res, urlObj, 'portal:admin');
        if (!actor) return;
        const body = await readJsonBody(req);
        const invite = store.mutate((st) => createPortalInvite(st, body, actor));
        return sendJson(res, 201, invite);
      }
      const inviteRevokeMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && inviteRevokeMatch) {
        const actor = requireAuth(req, res, urlObj, 'portal:admin');
        if (!actor) return;
        const invId = decodeURIComponent(inviteRevokeMatch[1]);
        const revoked = store.mutate((st) => revokePortalInvite(st, invId, actor));
        return sendJson(res, 200, revoked);
      }

      // Webhooks & Replay
      if (method === 'GET' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, res, urlObj, 'webhooks:read');
        if (!actor) return;
        return sendJson(res, 200, {
          webhooks: store.getState().webhooks || [],
          deliveries: (store.getState().webhookDeliveries || []).slice(-50),
        });
      }
      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, res, urlObj, 'webhooks:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const wh = store.mutate((st) =>
          createWebhookEndpoint(st, body, actor, { allowLoopback: allowLoopbackWebhooks })
        );
        return sendJson(res, 201, wh);
      }
      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, res, urlObj, 'webhooks:write');
        if (!actor) return;
        const whId = decodeURIComponent(whRotateMatch[1]);
        const body = await readJsonBody(req);
        const rotated = store.mutate((st) => rotateWebhookSecret(st, whId, actor, body.graceSeconds));
        return sendJson(res, 200, rotated);
      }
      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(req, res, urlObj, 'webhooks:write');
        if (!actor) return;
        const delId = decodeURIComponent(whReplayMatch[1]);
        const replayed = await replayDelivery(store.getState(), delId, actor, {
          allowLoopback: allowLoopbackWebhooks,
        });
        store.save();
        return sendJson(res, 200, replayed);
      }

      // Exports & Audit Chain
      if (method === 'GET' && pathname === '/api/exports/poams.csv') {
        const actor = requireAuth(req, res, urlObj, 'exports:read');
        if (!actor) return;
        const csv = exportPoamsCsv(store.getState(), actor, urlObj.searchParams.get('packageId'));
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="fedramp-poams.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/crypto.csv') {
        const actor = requireAuth(req, res, urlObj, 'exports:read');
        if (!actor) return;
        const csv = exportCryptoCsv(store.getState(), actor, urlObj.searchParams.get('packageId'));
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="fedramp-fips140-crypto.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        const actor = requireAuth(req, res, urlObj, 'exports:read');
        if (!actor) return;
        const csv = exportAuditCsv(store.getState(), actor);
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="fedramp-audit.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/conmon-pack.html') {
        const actor = requireAuth(req, res, urlObj, 'exports:read');
        if (!actor) return;
        const html = exportConMonPackHtml(store.getState(), actor, urlObj.searchParams.get('packageId'));
        return sendText(res, 200, html, 'text/html; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, res, urlObj, 'audit:read');
        if (!actor) return;
        const logs = (store.getState().auditLog || []).filter((e) => canAccessAgency(actor, e.agencyScope));
        const verification = verifyAuditChain(store.getState().auditLog || []);
        return sendJson(res, 200, { verification, entries: logs.slice(-100) });
      }

      return sendJson(res, 404, { error: 'Route not found', code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
        details: err.details || undefined,
      });
    }
  });

  server.on('close', () => {
    sseHub.closeAll();
  });

  return { server, store, sseHub };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3102);
  const { server } = createServer();
  server.listen(port, '127.0.0.1', () => {
    console.log(`FedRAMPForge listening on http://127.0.0.1:${port}`);
  });
}

module.exports = { createServer };
