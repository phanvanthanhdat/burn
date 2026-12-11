'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createSeedState } = require('./seed');
const {
  assertNoPrototypePollution,
  randomId,
  hashSecretPin,
  verifySecretPin,
  exportJwks,
  rotateSigningKey,
  issueSignedCertificate,
  signHmacToken,
  verifyHmacToken,
  assertPermission,
  assertRegionAccess,
  assertDualControlAndEsig,
  appendAudit,
  verifyAuditChain,
} = require('./security');
const {
  COMMODITY_TYPES,
  INCIDENT_DEADLINES,
  NON_WAIVABLE_CONTROLS,
  validateMshaMineId,
  validateTsfId,
  validateGistmClass,
  validateAhsFleetId,
  evaluateAhsFleetZone,
  evaluateSensorTelemetry,
  buildDefaultControls,
} = require('./minesec-engine');
const {
  evaluateSiteReadiness,
  runComplianceRadar,
} = require('./compliance-engine');
const {
  encryptVaultItem,
  sanitizeVaultMetadata,
  decryptVaultItem,
  rotateVaultMasterKey,
  setVaultLegalHold,
  shredVaultItem,
} = require('./vault-engine');
const {
  registerWebhook,
  sanitizeWebhook,
  dispatchWebhookEvent,
} = require('./webhook-engine');
const {
  exportSitesCsv,
  exportFleetsCsv,
  exportTelemetryCsv,
  buildDossierJson,
  buildDossierHtml,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 1024 * 1024;

const STATIC_MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function applySecurityHeaders(res) {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
}

function sendJson(res, status, data) {
  applySecurityHeaders(res);
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendText(res, status, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  applySecurityHeaders(res);
  const buf = Buffer.from(String(text), 'utf8');
  res.writeHead(status, {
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
        const err = new Error('Request payload exceeds 1MB limit');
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
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') {
          reject(err);
          return;
        }
        const parseErr = new Error('Malformed JSON request body');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

function hasPathTraversal(rawUrl) {
  const pathOnly = String(rawUrl || '').split('?')[0];
  let decoded = pathOnly;
  try {
    decoded = decodeURIComponent(pathOnly);
  } catch {
    return true;
  }
  if (
    pathOnly.includes('..') ||
    decoded.includes('..') ||
    pathOnly.includes('\\') ||
    decoded.includes('\\') ||
    pathOnly.includes('\0') ||
    decoded.includes('\0')
  ) {
    return true;
  }
  return false;
}

function createServer(options = {}) {
  const dataFile = options.dataFile || null;
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const store = new AtomicStore(dataFile, createSeedState);
  const sseHub = new SseHub();

  function authenticate(req, urlObj) {
    const state = store.getState();
    const headerKey = req.headers['x-api-key'];
    const authHeader = req.headers['authorization'];
    let token = headerKey;
    if (!token && authHeader && authHeader.startsWith('Bearer ')) {
      token = authHeader.slice(7).trim();
    }
    if (!token && urlObj && urlObj.searchParams.get('apiKey')) {
      token = urlObj.searchParams.get('apiKey');
    }
    if (!token) return null;
    return (state.users || []).find((u) => u.apiKey === token) || null;
  }

  function requireActor(req, urlObj) {
    const actor = authenticate(req, urlObj);
    if (!actor) {
      const err = new Error('Valid X-API-Key or Bearer token required');
      err.status = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    return actor;
  }

  function getEsigPin(req, body) {
    return req.headers['x-esig-pin'] || (body && body.esigPin) || null;
  }

  function findSiteOr404(state, siteId) {
    const site = (state.sites || []).find((s) => s.id === siteId);
    if (!site) {
      const err = new Error(`Mine site "${siteId}" not found`);
      err.status = 404;
      err.code = 'SITE_NOT_FOUND';
      throw err;
    }
    return site;
  }

  function authenticatePortalSession(req, urlObj) {
    const state = store.getState();
    const token =
      req.headers['x-portal-token'] ||
      (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
        ? req.headers.authorization.slice(7).trim()
        : null) ||
      (urlObj && urlObj.searchParams.get('token'));

    const verified = verifyHmacToken(token, state.meta.hmacSecret, 'MSXP1');
    if (!verified.valid) {
      const err = new Error(`Portal session invalid: ${verified.reason}`);
      err.status = 401;
      err.code = 'INVALID_PORTAL_SESSION';
      throw err;
    }
    if ((state.revokedPortalJtis || []).includes(verified.payload.jti)) {
      const err = new Error('Portal session has been revoked');
      err.status = 401;
      err.code = 'PORTAL_SESSION_REVOKED';
      throw err;
    }
    const link = (state.portalLinks || []).find((l) => l.id === verified.payload.linkId);
    if (!link || !link.active) {
      const err = new Error('Portal link is no longer active');
      err.status = 401;
      err.code = 'PORTAL_LINK_REVOKED';
      throw err;
    }
    return { session: verified.payload, link };
  }

  function emitEvent(eventName, payload, regionScope = 'ALL') {
    sseHub.broadcast(eventName, payload, regionScope);
    const state = store.getState();
    dispatchWebhookEvent(state, eventName, payload, {
      allowLoopback: allowLoopbackWebhooks,
    }).then(() => {
      store.save();
    }).catch(() => {
      // keep request flow non-blocking
    });
  }

  function serveStatic(res, relPath) {
    const safeRel = relPath.replace(/^\/+/, '');
    const full = path.resolve(PUBLIC_DIR, safeRel);
    if (!full.startsWith(path.resolve(PUBLIC_DIR))) {
      sendJson(res, 403, { error: 'Forbidden path', code: 'FORBIDDEN_PATH' });
      return;
    }
    if (!fs.existsSync(full) || !fs.statSync(full).isFile()) {
      sendJson(res, 404, { error: 'Not found', code: 'NOT_FOUND' });
      return;
    }
    const ext = path.extname(full).toLowerCase();
    const content = fs.readFileSync(full);
    applySecurityHeaders(res);
    res.writeHead(200, {
      'Content-Type': STATIC_MIME[ext] || 'application/octet-stream',
      'Content-Length': content.length,
      'Cache-Control': 'no-store',
    });
    res.end(content);
  }

  async function handleRequest(req, res) {
    if (hasPathTraversal(req.url)) {
      return sendJson(res, 403, { error: 'Path traversal blocked', code: 'FORBIDDEN_PATH' });
    }

    const urlObj = new URL(req.url, 'http://localhost');
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();
    const state = store.getState();

    // Public Static Routes
    if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      return serveStatic(res, 'index.html');
    }
    if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
      return serveStatic(res, 'portal.html');
    }
    if (method === 'GET' && ['/styles.css', '/app.js', '/portal.js', '/widget.js'].includes(pathname)) {
      return serveStatic(res, pathname.slice(1));
    }

    // Public Health & JWKS & Widget Posture
    if (method === 'GET' && pathname === '/health') {
      return sendJson(res, 200, {
        status: 'ok',
        product: 'MineSecForge',
        version: state.meta.version,
        sitesCount: (state.sites || []).length,
        auditEntries: (state.auditLog || []).length,
        ts: new Date().toISOString(),
      });
    }

    if (method === 'GET' && pathname === '/.well-known/jwks.json') {
      return sendJson(res, 200, exportJwks(state));
    }

    const widgetMatch = pathname.match(/^\/api\/widget\/([^/]+)$/);
    if (method === 'GET' && widgetMatch) {
      const siteId = decodeURIComponent(widgetMatch[1]);
      const site = findSiteOr404(state, siteId);
      const ev = evaluateSiteReadiness(state, site.id);
      return sendJson(res, 200, {
        siteId: site.id,
        siteName: site.name,
        mshaMineId: site.mshaMineId,
        tsfId: site.tsfId,
        gistmClass: site.gistmClass,
        gateStatus: ev.gateStatus,
        readinessScore: ev.readinessScore,
        certified: ev.certified,
        certKid: site.certification ? site.certification.kid : null,
        evaluatedAt: ev.evaluatedAt,
      });
    }

    // Public Portal Session Login & Authenticated External Portal Routes
    if (method === 'POST' && pathname === '/api/portal/session') {
      const body = await readJsonBody(req);
      const link = (state.portalLinks || []).find((l) => l.id === body.linkId && l.active);
      if (!link || !verifySecretPin(body.pin, link.pinHash)) {
        return sendJson(res, 401, { error: 'Invalid portal link ID or PIN', code: 'PORTAL_AUTH_FAILED' });
      }
      const jti = randomId('msxp');
      const expiresAtMs = Date.now() + 2 * 60 * 60 * 1000;
      const token = signHmacToken(
        'MSXP1',
        {
          jti,
          linkId: link.id,
          siteId: link.siteId,
          audience: link.audience,
          exp: expiresAtMs,
        },
        state.meta.hmacSecret
      );
      store.mutate((s) => {
        appendAudit(s, { id: `portal:${link.id}`, role: 'EXTERNAL_PORTAL' }, 'PORTAL_SESSION_ISSUED', 'PORTAL_LINK', link.id, {
          siteId: link.siteId,
          jti,
        });
      });
      return sendJson(res, 200, {
        token,
        prefix: 'MSXP1',
        jti,
        siteId: link.siteId,
        audience: link.audience,
        expiresAt: new Date(expiresAtMs).toISOString(),
      });
    }

    if (method === 'GET' && pathname === '/api/portal/view') {
      const { session, link } = authenticatePortalSession(req, urlObj);
      const site = findSiteOr404(state, session.siteId);
      const ev = evaluateSiteReadiness(state, site.id);
      const fleets = (state.fleetZones || [])
        .filter((f) => f.siteId === site.id)
        .map((f) => ({
          id: f.id,
          ahsFleetId: f.ahsFleetId,
          oemVendor: f.oemVendor,
          truckCount: f.truckCount,
          slTarget: f.slTarget,
          slAchieved: f.slAchieved,
          aStopAirGapped: f.aStopAirGapped,
          remoteOverrideDisabled: f.remoteOverrideDisabled,
          status: f.status,
          certKid: f.certificate ? f.certificate.kid : null,
        }));
      const telemetry = (state.telemetryChecks || [])
        .filter((t) => t.siteId === site.id)
        .map((t) => ({
          id: t.id,
          sensorId: t.sensorId,
          sensorType: t.sensorType,
          readingValue: t.readingValue,
          tarpLevel: t.tarpLevel,
          sensorSignatureValid: t.sensorSignatureValid,
          status: t.status,
          recordedAt: t.recordedAt,
        }));
      return sendJson(res, 200, {
        portalLabel: link.label,
        audience: link.audience,
        site: {
          id: site.id,
          name: site.name,
          mshaMineId: site.mshaMineId,
          tsfId: site.tsfId,
          gistmClass: site.gistmClass,
          commodity: site.commodity,
          region: site.region,
          eorFirm: site.eorFirm,
          itrbActive: site.itrbActive,
        },
        evaluation: ev,
        fleets,
        telemetry,
        certification: site.certification ? { token: site.certification.token, kid: site.certification.kid, issuedAt: site.certification.issuedAt } : null,
      });
    }

    if (method === 'POST' && pathname === '/api/portal/vendor-submission') {
      const { session } = authenticatePortalSession(req, urlObj);
      const body = await readJsonBody(req);
      if (!body.vendorName || !body.roleType) {
        return sendJson(res, 400, { error: 'vendorName and roleType are required', code: 'VALIDATION_ERROR' });
      }
      const created = store.mutate((s) => {
        const rec = {
          id: randomId('vnd'),
          siteId: session.siteId,
          vendorName: String(body.vendorName).trim(),
          roleType: String(body.roleType).trim().toUpperCase(),
          iec62443Certified: Boolean(body.iec62443Certified),
          uncontrolledRemoteAccess: Boolean(body.uncontrolledRemoteAccess),
          submittedViaPortal: true,
          status: 'PENDING_REVIEW',
          createdBy: `portal:${session.linkId}`,
          approvedBy: null,
          approvedAt: null,
          certificate: null,
          createdAt: new Date().toISOString(),
        };
        s.vendors.push(rec);
        appendAudit(s, { id: `portal:${session.linkId}`, role: 'EXTERNAL_PORTAL' }, 'PORTAL_VENDOR_SUBMITTED', 'VENDOR', rec.id, {
          siteId: session.siteId,
          vendorName: rec.vendorName,
        });
        return rec;
      });
      emitEvent('vendor.submitted', { vendorId: created.id, siteId: session.siteId });
      return sendJson(res, 201, created);
    }

    if (method === 'GET' && pathname === '/api/portal/dossier') {
      const { session } = authenticatePortalSession(req, urlObj);
      const format = String(urlObj.searchParams.get('format') || 'json').toLowerCase();
      const site = findSiteOr404(state, session.siteId);
      const ev = evaluateSiteReadiness(state, site.id);
      const cert = issueSignedCertificate(state, 'MSPR1', {
        siteId: site.id,
        mshaMineId: site.mshaMineId,
        tsfId: site.tsfId,
        gateStatus: ev.gateStatus,
        readinessScore: ev.readinessScore,
        audience: session.audience,
      });
      const dossier = buildDossierJson(state, site.id, cert);
      if (format === 'html') {
        return sendText(res, 200, buildDossierHtml(dossier), 'text/html; charset=utf-8');
      }
      return sendJson(res, 200, dossier);
    }

    if (method === 'POST' && pathname === '/api/portal/revoke-session') {
      const { session } = authenticatePortalSession(req, urlObj);
      store.mutate((s) => {
        if (!Array.isArray(s.revokedPortalJtis)) s.revokedPortalJtis = [];
        s.revokedPortalJtis.push(session.jti);
        appendAudit(s, { id: `portal:${session.linkId}`, role: 'EXTERNAL_PORTAL' }, 'PORTAL_SESSION_REVOKED', 'PORTAL_SESSION', session.jti, {
          siteId: session.siteId,
        });
      });
      return sendJson(res, 200, { revoked: true, jti: session.jti });
    }

    // Authenticated API Routes
    const actor = requireActor(req, urlObj);

    if (method === 'GET' && pathname === '/api/me') {
      return sendJson(res, 200, {
        id: actor.id,
        name: actor.name,
        role: actor.role,
        regionScope: actor.regionScope,
      });
    }

    if (method === 'GET' && pathname === '/api/metrics') {
      assertPermission(actor, 'overview:read');
      const radar = runComplianceRadar(state, actor.regionScope);
      const lines = [
        '# HELP minesecforge_sites_total Total mine sites in scope',
        '# TYPE minesecforge_sites_total gauge',
        `minesecforge_sites_total ${radar.totalSites}`,
        '# HELP minesecforge_sites_passed Mine sites passing readiness gate',
        '# TYPE minesecforge_sites_passed gauge',
        `minesecforge_sites_passed ${radar.passedSites}`,
        '# HELP minesecforge_sites_blocked Mine sites blocked by GISTM/MSHA/OT gate',
        '# TYPE minesecforge_sites_blocked gauge',
        `minesecforge_sites_blocked ${radar.blockedSites}`,
        '# HELP minesecforge_active_alerts_total Active safety/cyber blockers',
        '# TYPE minesecforge_active_alerts_total gauge',
        `minesecforge_active_alerts_total ${radar.alertCount}`,
        '# HELP minesecforge_audit_entries_total Tamper-evident audit entries',
        '# TYPE minesecforge_audit_entries_total counter',
        `minesecforge_audit_entries_total ${(state.auditLog || []).length}`,
      ];
      return sendText(res, 200, lines.join('\n') + '\n', 'text/plain; version=0.0.4; charset=utf-8');
    }

    // Domain Validators
    if (method === 'GET' && pathname === '/api/validators/msha') {
      return sendJson(res, 200, validateMshaMineId(urlObj.searchParams.get('id') || ''));
    }
    if (method === 'GET' && pathname === '/api/validators/tsf') {
      return sendJson(res, 200, validateTsfId(urlObj.searchParams.get('id') || ''));
    }
    if (method === 'GET' && pathname === '/api/validators/gistm') {
      return sendJson(res, 200, validateGistmClass(urlObj.searchParams.get('class') || ''));
    }
    if (method === 'GET' && pathname === '/api/validators/ahs') {
      return sendJson(res, 200, validateAhsFleetId(urlObj.searchParams.get('id') || ''));
    }

    // SSE Stream
    if (method === 'GET' && pathname === '/api/stream') {
      assertPermission(actor, 'overview:read');
      applySecurityHeaders(res);
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        Connection: 'keep-alive',
      });
      sseHub.addClient(res, actor);
      return;
    }

    // Overview & Radar
    if (method === 'GET' && pathname === '/api/overview') {
      assertPermission(actor, 'overview:read');
      const radar = runComplianceRadar(state, actor.regionScope);
      return sendJson(res, 200, {
        product: 'MineSecForge',
        actor: { id: actor.id, name: actor.name, role: actor.role, regionScope: actor.regionScope },
        summary: {
          totalSites: radar.totalSites,
          passedSites: radar.passedSites,
          blockedSites: radar.blockedSites,
          frozenSites: radar.frozenSites,
          alertCount: radar.alertCount,
          totalExposureCents: radar.totalExposureCents,
          fleetZonesCount: (state.fleetZones || []).length,
          telemetryChecksCount: (state.telemetryChecks || []).length,
          openIncidentsCount: (state.incidents || []).filter((i) => i.status !== 'CLOSED').length,
          vaultItemsCount: (state.vaultItems || []).filter((v) => !v.shredded).length,
        },
        evaluations: radar.evaluations,
        alerts: radar.alerts,
      });
    }

    if (method === 'POST' && pathname === '/api/radar/run') {
      assertPermission(actor, 'radar:run');
      const radar = runComplianceRadar(state, actor.regionScope);
      store.mutate((s) => {
        appendAudit(s, actor, 'COMPLIANCE_RADAR_EXECUTED', 'RADAR', 'global', {
          totalSites: radar.totalSites,
          blockedSites: radar.blockedSites,
          alertCount: radar.alertCount,
        }, actor.regionScope);
      });
      emitEvent('radar.completed', { alertCount: radar.alertCount, blockedSites: radar.blockedSites }, actor.regionScope);
      return sendJson(res, 200, radar);
    }

    // Sites CRUD + Controls + Gate + Certify + Freeze
    if (method === 'GET' && pathname === '/api/sites') {
      assertPermission(actor, 'sites:read');
      const scope = String(actor.regionScope || 'ALL').toUpperCase();
      const sites = (state.sites || [])
        .filter((s) => scope === 'ALL' || String(s.region || '').toUpperCase() === scope)
        .map((s) => ({ ...s, evaluation: evaluateSiteReadiness(state, s.id) }));
      return sendJson(res, 200, { sites });
    }

    if (method === 'POST' && pathname === '/api/sites') {
      assertPermission(actor, 'sites:write');
      const body = await readJsonBody(req);
      const region = String(body.region || 'NA').toUpperCase();
      assertRegionAccess(actor, region);

      const mshaCheck = validateMshaMineId(body.mshaMineId);
      if (!mshaCheck.valid) {
        return sendJson(res, 400, { error: mshaCheck.reason, code: 'INVALID_MSHA_MINE_ID' });
      }
      const tsfCheck = validateTsfId(body.tsfId);
      if (!tsfCheck.valid) {
        return sendJson(res, 400, { error: tsfCheck.reason, code: 'INVALID_TSF_ID' });
      }
      const gistmCheck = validateGistmClass(body.gistmClass || 'HIGH');
      if (!gistmCheck.valid) {
        return sendJson(res, 400, { error: gistmCheck.reason, code: 'INVALID_GISTM_CLASS' });
      }
      const commodity = String(body.commodity || 'COPPER').toUpperCase();
      if (!COMMODITY_TYPES.has(commodity)) {
        return sendJson(res, 400, { error: `Unsupported commodity "${commodity}"`, code: 'INVALID_COMMODITY' });
      }
      if (!body.name || !body.eorFirm) {
        return sendJson(res, 400, { error: 'name and eorFirm are required', code: 'VALIDATION_ERROR' });
      }

      const created = store.mutate((s) => {
        const rec = {
          id: randomId('site'),
          name: String(body.name).trim(),
          mshaMineId: mshaCheck.normalized,
          tsfId: tsfCheck.normalized,
          gistmClass: gistmCheck.normalized,
          commodity,
          region,
          eorFirm: String(body.eorFirm).trim(),
          itrbActive: Boolean(body.itrbActive !== false),
          dailyOreRevenueCents: String(body.dailyOreRevenueCents || '150000000'),
          frozen: false,
          freezeReason: null,
          controls: buildDefaultControls(),
          certification: null,
          createdBy: actor.id,
          createdAt: new Date().toISOString(),
        };
        s.sites.push(rec);
        appendAudit(s, actor, 'SITE_CREATED', 'SITE', rec.id, {
          mshaMineId: rec.mshaMineId,
          tsfId: rec.tsfId,
          gistmClass: rec.gistmClass,
        }, rec.region);
        return rec;
      });
      emitEvent('site.created', { siteId: created.id, mshaMineId: created.mshaMineId }, created.region);
      return sendJson(res, 201, { ...created, evaluation: evaluateSiteReadiness(state, created.id) });
    }

    const siteControlMatch = pathname.match(/^\/api\/sites\/([^/]+)\/controls\/([^/]+)$/);
    if (method === 'PATCH' && siteControlMatch) {
      assertPermission(actor, 'controls:write');
      const siteId = decodeURIComponent(siteControlMatch[1]);
      const controlCode = decodeURIComponent(siteControlMatch[2]).toUpperCase();
      const site = findSiteOr404(state, siteId);
      assertRegionAccess(actor, site.region);
      const body = await readJsonBody(req);
      const nextStatus = String(body.status || '').toUpperCase();
      if (!['PASS', 'FAIL', 'PENDING'].includes(nextStatus)) {
        return sendJson(res, 400, { error: 'Control status must be PASS, FAIL, or PENDING', code: 'INVALID_STATUS' });
      }
      const ctrl = (site.controls || []).find((c) => c.code === controlCode);
      if (!ctrl) {
        return sendJson(res, 404, { error: `Control "${controlCode}" not found`, code: 'CONTROL_NOT_FOUND' });
      }
      const updated = store.mutate((s) => {
        const targetSite = findSiteOr404(s, siteId);
        const targetCtrl = targetSite.controls.find((c) => c.code === controlCode);
        targetCtrl.status = nextStatus;
        targetCtrl.evidenceRef = body.evidenceRef ? String(body.evidenceRef) : targetCtrl.evidenceRef;
        targetCtrl.updatedAt = new Date().toISOString();
        targetCtrl.updatedBy = actor.id;
        appendAudit(s, actor, 'CONTROL_UPDATED', 'CONTROL', `${siteId}:${controlCode}`, {
          status: nextStatus,
          evidenceRef: targetCtrl.evidenceRef,
        }, targetSite.region);
        return targetCtrl;
      });
      return sendJson(res, 200, { control: updated, evaluation: evaluateSiteReadiness(state, siteId) });
    }

    const siteActionMatch = pathname.match(/^\/api\/sites\/([^/]+)\/(gate|certify|freeze|unfreeze|dossier)$/);
    if (siteActionMatch) {
      const siteId = decodeURIComponent(siteActionMatch[1]);
      const action = siteActionMatch[2];
      const site = findSiteOr404(state, siteId);
      assertRegionAccess(actor, site.region);

      if (action === 'gate' && method === 'GET') {
        assertPermission(actor, 'sites:read');
        return sendJson(res, 200, evaluateSiteReadiness(state, site.id));
      }

      if (action === 'dossier' && method === 'GET') {
        assertPermission(actor, 'exports:read');
        const format = String(urlObj.searchParams.get('format') || 'json').toLowerCase();
        const ev = evaluateSiteReadiness(state, site.id);
        const cert = issueSignedCertificate(state, 'MSPR1', {
          siteId: site.id,
          mshaMineId: site.mshaMineId,
          tsfId: site.tsfId,
          gateStatus: ev.gateStatus,
          readinessScore: ev.readinessScore,
          requestedBy: actor.id,
        });
        const dossier = buildDossierJson(state, site.id, cert);
        if (format === 'html') {
          return sendText(res, 200, buildDossierHtml(dossier), 'text/html; charset=utf-8');
        }
        return sendJson(res, 200, dossier);
      }

      if (action === 'certify' && method === 'POST') {
        assertPermission(actor, 'sites:certify');
        const body = await readJsonBody(req);
        assertDualControlAndEsig(actor, site.createdBy, getEsigPin(req, body), 'mine site readiness certification');
        const ev = evaluateSiteReadiness(state, site.id);
        if (ev.gateStatus !== 'PASS') {
          return sendJson(res, 409, {
            error: 'Cannot certify mine site while operational readiness blockers remain',
            code: 'SITE_GATE_BLOCKED',
            evaluation: ev,
          });
        }
        const cert = store.mutate((s) => {
          const target = findSiteOr404(s, site.id);
          const issued = issueSignedCertificate(s, 'MSST1', {
            siteId: target.id,
            mshaMineId: target.mshaMineId,
            tsfId: target.tsfId,
            gistmClass: target.gistmClass,
            readinessScore: ev.readinessScore,
            certifiedBy: actor.id,
          });
          target.certification = issued;
          appendAudit(s, actor, 'SITE_CERTIFIED', 'SITE', target.id, {
            certType: 'MSST1',
            kid: issued.kid,
            jti: issued.jti,
          }, target.region);
          return issued;
        });
        emitEvent('site.certified', { siteId: site.id, jti: cert.jti }, site.region);
        return sendJson(res, 200, { siteId: site.id, certificate: cert, evaluation: evaluateSiteReadiness(state, site.id) });
      }

      if (action === 'freeze' && method === 'POST') {
        assertPermission(actor, 'governance:freeze');
        const body = await readJsonBody(req);
        assertDualControlAndEsig(actor, null, getEsigPin(req, body), 'operational safety freeze');
        store.mutate((s) => {
          const target = findSiteOr404(s, site.id);
          target.frozen = true;
          target.freezeReason = String(body.reason || 'Executive GISTM/MSHA Safety Halt');
          target.frozenBy = actor.id;
          target.frozenAt = new Date().toISOString();
          appendAudit(s, actor, 'SITE_FROZEN', 'SITE', target.id, { reason: target.freezeReason }, target.region);
        });
        emitEvent('site.frozen', { siteId: site.id }, site.region);
        return sendJson(res, 200, { siteId: site.id, frozen: true, evaluation: evaluateSiteReadiness(state, site.id) });
      }

      if (action === 'unfreeze' && method === 'POST') {
        assertPermission(actor, 'governance:freeze');
        const body = await readJsonBody(req);
        assertDualControlAndEsig(actor, null, getEsigPin(req, body), 'operational freeze release');
        store.mutate((s) => {
          const target = findSiteOr404(s, site.id);
          target.frozen = false;
          target.freezeReason = null;
          appendAudit(s, actor, 'SITE_UNFROZEN', 'SITE', target.id, {}, target.region);
        });
        emitEvent('site.unfrozen', { siteId: site.id }, site.region);
        return sendJson(res, 200, { siteId: site.id, frozen: false, evaluation: evaluateSiteReadiness(state, site.id) });
      }
    }

    const singleSiteMatch = pathname.match(/^\/api\/sites\/([^/]+)$/);
    if (method === 'GET' && singleSiteMatch) {
      assertPermission(actor, 'sites:read');
      const site = findSiteOr404(state, decodeURIComponent(singleSiteMatch[1]));
      assertRegionAccess(actor, site.region);
      return sendJson(res, 200, { ...site, evaluation: evaluateSiteReadiness(state, site.id) });
    }

    // Autonomous Haulage Fleet Zones
    if (method === 'GET' && pathname === '/api/fleets') {
      assertPermission(actor, 'fleets:read');
      const siteFilter = urlObj.searchParams.get('siteId');
      const scope = String(actor.regionScope || 'ALL').toUpperCase();
      const allowedSiteIds = new Set(
        (state.sites || [])
          .filter((s) => scope === 'ALL' || String(s.region).toUpperCase() === scope)
          .map((s) => s.id)
      );
      const fleets = (state.fleetZones || [])
        .filter((f) => allowedSiteIds.has(f.siteId) && (!siteFilter || f.siteId === siteFilter))
        .map((f) => ({ ...f, evaluation: evaluateAhsFleetZone(f) }));
      return sendJson(res, 200, { fleets });
    }

    if (method === 'POST' && pathname === '/api/fleets') {
      assertPermission(actor, 'fleets:write');
      const body = await readJsonBody(req);
      const site = findSiteOr404(state, body.siteId);
      assertRegionAccess(actor, site.region);
      const ahsCheck = validateAhsFleetId(body.ahsFleetId);
      if (!ahsCheck.valid) {
        return sendJson(res, 400, { error: ahsCheck.reason, code: 'INVALID_AHS_FLEET_ID' });
      }
      const created = store.mutate((s) => {
        const rec = {
          id: randomId('fleet'),
          siteId: site.id,
          ahsFleetId: ahsCheck.normalized,
          oemVendor: String(body.oemVendor || 'Autonomous Haulage OEM').trim(),
          truckCount: Math.max(1, Number(body.truckCount || 10)),
          slTarget: Number(body.slTarget || 3),
          slAchieved: Number(body.slAchieved || 0),
          aStopAirGapped: Boolean(body.aStopAirGapped),
          remoteOverrideDisabled: Boolean(body.remoteOverrideDisabled),
          itOtDmzEnforced: Boolean(body.itOtDmzEnforced),
          firmwareSigned: Boolean(body.firmwareSigned),
          status: 'PENDING_APPROVAL',
          createdBy: actor.id,
          approvedBy: null,
          approvedAt: null,
          certificate: null,
          createdAt: new Date().toISOString(),
        };
        s.fleetZones.push(rec);
        appendAudit(s, actor, 'AHS_FLEET_REGISTERED', 'FLEET_ZONE', rec.id, {
          siteId: site.id,
          ahsFleetId: rec.ahsFleetId,
        }, site.region);
        return rec;
      });
      return sendJson(res, 201, { ...created, evaluation: evaluateAhsFleetZone(created) });
    }

    const fleetPatchMatch = pathname.match(/^\/api\/fleets\/([^/]+)$/);
    if (method === 'PATCH' && fleetPatchMatch) {
      assertPermission(actor, 'fleets:write');
      const zoneId = decodeURIComponent(fleetPatchMatch[1]);
      const zone = (state.fleetZones || []).find((f) => f.id === zoneId);
      if (!zone) return sendJson(res, 404, { error: 'Fleet zone not found', code: 'FLEET_NOT_FOUND' });
      const site = findSiteOr404(state, zone.siteId);
      assertRegionAccess(actor, site.region);
      const body = await readJsonBody(req);
      const updated = store.mutate((s) => {
        const target = s.fleetZones.find((f) => f.id === zoneId);
        if (body.slAchieved !== undefined) target.slAchieved = Number(body.slAchieved);
        if (body.slTarget !== undefined) target.slTarget = Number(body.slTarget);
        if (body.aStopAirGapped !== undefined) target.aStopAirGapped = Boolean(body.aStopAirGapped);
        if (body.remoteOverrideDisabled !== undefined) target.remoteOverrideDisabled = Boolean(body.remoteOverrideDisabled);
        if (body.itOtDmzEnforced !== undefined) target.itOtDmzEnforced = Boolean(body.itOtDmzEnforced);
        if (body.firmwareSigned !== undefined) target.firmwareSigned = Boolean(body.firmwareSigned);
        target.status = 'PENDING_APPROVAL';
        target.certificate = null;
        appendAudit(s, actor, 'AHS_FLEET_UPDATED', 'FLEET_ZONE', target.id, {
          slAchieved: target.slAchieved,
          aStopAirGapped: target.aStopAirGapped,
          remoteOverrideDisabled: target.remoteOverrideDisabled,
        }, site.region);
        return target;
      });
      return sendJson(res, 200, { ...updated, evaluation: evaluateAhsFleetZone(updated) });
    }

    const fleetApproveMatch = pathname.match(/^\/api\/fleets\/([^/]+)\/approve$/);
    if (method === 'POST' && fleetApproveMatch) {
      assertPermission(actor, 'fleets:approve');
      const zoneId = decodeURIComponent(fleetApproveMatch[1]);
      const zone = (state.fleetZones || []).find((f) => f.id === zoneId);
      if (!zone) return sendJson(res, 404, { error: 'Fleet zone not found', code: 'FLEET_NOT_FOUND' });
      const site = findSiteOr404(state, zone.siteId);
      assertRegionAccess(actor, site.region);
      const body = await readJsonBody(req);
      assertDualControlAndEsig(actor, zone.createdBy, getEsigPin(req, body), 'AHS override air-gap approval');

      // Atomic pre-mutation validation (preserve persisted state if 409)
      const candidate = {
        ...zone,
        slAchieved: body.slAchieved !== undefined ? Number(body.slAchieved) : zone.slAchieved,
        aStopAirGapped: body.aStopAirGapped !== undefined ? Boolean(body.aStopAirGapped) : zone.aStopAirGapped,
        remoteOverrideDisabled:
          body.remoteOverrideDisabled !== undefined ? Boolean(body.remoteOverrideDisabled) : zone.remoteOverrideDisabled,
        itOtDmzEnforced: body.itOtDmzEnforced !== undefined ? Boolean(body.itOtDmzEnforced) : zone.itOtDmzEnforced,
        firmwareSigned: body.firmwareSigned !== undefined ? Boolean(body.firmwareSigned) : zone.firmwareSigned,
      };
      const evalRes = evaluateAhsFleetZone(candidate);
      if (!evalRes.compliant) {
        return sendJson(res, 409, {
          error: 'Autonomous haulage override air-gap or IEC 62443 SL requirements failed',
          code: 'AHS_OVERRIDE_AIRGAP_VIOLATION',
          issues: evalRes.issues,
        });
      }

      const approved = store.mutate((s) => {
        const target = s.fleetZones.find((f) => f.id === zoneId);
        target.slAchieved = candidate.slAchieved;
        target.aStopAirGapped = candidate.aStopAirGapped;
        target.remoteOverrideDisabled = candidate.remoteOverrideDisabled;
        target.itOtDmzEnforced = candidate.itOtDmzEnforced;
        target.firmwareSigned = candidate.firmwareSigned;
        target.status = 'APPROVED';
        target.approvedBy = actor.id;
        target.approvedAt = new Date().toISOString();
        target.certificate = issueSignedCertificate(s, 'MSFL1', {
          zoneId: target.id,
          siteId: target.siteId,
          ahsFleetId: target.ahsFleetId,
          slTarget: target.slTarget,
          slAchieved: target.slAchieved,
          aStopAirGapped: target.aStopAirGapped,
          remoteOverrideDisabled: target.remoteOverrideDisabled,
          approvedBy: actor.id,
        });
        appendAudit(s, actor, 'AHS_FLEET_APPROVED', 'FLEET_ZONE', target.id, {
          certType: 'MSFL1',
          jti: target.certificate.jti,
        }, site.region);
        return target;
      });
      emitEvent('fleet.approved', { zoneId: approved.id, siteId: site.id }, site.region);
      return sendJson(res, 200, approved);
    }

    // Piezometer & TSF Telemetry Integrity Ledger
    if (method === 'GET' && pathname === '/api/telemetry') {
      assertPermission(actor, 'telemetry:read');
      const siteFilter = urlObj.searchParams.get('siteId');
      const scope = String(actor.regionScope || 'ALL').toUpperCase();
      const allowedSiteIds = new Set(
        (state.sites || [])
          .filter((s) => scope === 'ALL' || String(s.region).toUpperCase() === scope)
          .map((s) => s.id)
      );
      const telemetry = (state.telemetryChecks || [])
        .filter((t) => allowedSiteIds.has(t.siteId) && (!siteFilter || t.siteId === siteFilter))
        .map((t) => ({ ...t, evaluation: evaluateSensorTelemetry(t) }));
      return sendJson(res, 200, { telemetry });
    }

    if (method === 'POST' && pathname === '/api/telemetry') {
      assertPermission(actor, 'telemetry:write');
      const body = await readJsonBody(req);
      const site = findSiteOr404(state, body.siteId);
      assertRegionAccess(actor, site.region);
      if (!body.sensorId) {
        return sendJson(res, 400, { error: 'sensorId is required', code: 'VALIDATION_ERROR' });
      }
      const evalT = evaluateSensorTelemetry(body);
      const created = store.mutate((s) => {
        const rec = {
          id: randomId('tel'),
          siteId: site.id,
          sensorId: String(body.sensorId).trim().toUpperCase(),
          sensorType: evalT.sensorType,
          readingValue: Number(body.readingValue),
          amberThreshold: Number(body.amberThreshold),
          redThreshold: Number(body.redThreshold),
          tarpLevel: evalT.computedTarp,
          sensorSignatureValid: body.sensorSignatureValid !== false,
          flatlineDetected: Boolean(body.flatlineDetected),
          status: 'PENDING_APPROVAL',
          createdBy: actor.id,
          approvedBy: null,
          approvedAt: null,
          certificate: null,
          recordedAt: new Date().toISOString(),
        };
        s.telemetryChecks.push(rec);
        appendAudit(s, actor, 'TELEMETRY_LOGGED', 'TELEMETRY', rec.id, {
          siteId: site.id,
          sensorId: rec.sensorId,
          tarpLevel: rec.tarpLevel,
          tamperSuspected: evalT.tamperSuspected,
        }, site.region);
        return rec;
      });
      if (evalT.tamperSuspected || evalT.computedTarp === 'RED' || evalT.computedTarp === 'EMERGENCY_EVAC') {
        emitEvent('telemetry.alert', { checkId: created.id, siteId: site.id, tarpLevel: created.tarpLevel }, site.region);
      }
      return sendJson(res, 201, { ...created, evaluation: evalT });
    }

    const telPatchMatch = pathname.match(/^\/api\/telemetry\/([^/]+)$/);
    if (method === 'PATCH' && telPatchMatch) {
      assertPermission(actor, 'telemetry:write');
      const checkId = decodeURIComponent(telPatchMatch[1]);
      const rec = (state.telemetryChecks || []).find((t) => t.id === checkId);
      if (!rec) return sendJson(res, 404, { error: 'Telemetry check not found', code: 'TELEMETRY_NOT_FOUND' });
      const site = findSiteOr404(state, rec.siteId);
      assertRegionAccess(actor, site.region);
      const body = await readJsonBody(req);
      const updated = store.mutate((s) => {
        const target = s.telemetryChecks.find((t) => t.id === checkId);
        if (body.readingValue !== undefined) target.readingValue = Number(body.readingValue);
        if (body.sensorSignatureValid !== undefined) target.sensorSignatureValid = Boolean(body.sensorSignatureValid);
        if (body.flatlineDetected !== undefined) target.flatlineDetected = Boolean(body.flatlineDetected);
        const ev = evaluateSensorTelemetry({ ...target, tarpLevel: body.tarpLevel });
        target.tarpLevel = ev.computedTarp;
        target.status = 'PENDING_APPROVAL';
        target.certificate = null;
        appendAudit(s, actor, 'TELEMETRY_UPDATED', 'TELEMETRY', target.id, {
          readingValue: target.readingValue,
          tarpLevel: target.tarpLevel,
        }, site.region);
        return target;
      });
      return sendJson(res, 200, { ...updated, evaluation: evaluateSensorTelemetry(updated) });
    }

    const telApproveMatch = pathname.match(/^\/api\/telemetry\/([^/]+)\/approve$/);
    if (method === 'POST' && telApproveMatch) {
      assertPermission(actor, 'telemetry:approve');
      const checkId = decodeURIComponent(telApproveMatch[1]);
      const rec = (state.telemetryChecks || []).find((t) => t.id === checkId);
      if (!rec) return sendJson(res, 404, { error: 'Telemetry check not found', code: 'TELEMETRY_NOT_FOUND' });
      const site = findSiteOr404(state, rec.siteId);
      assertRegionAccess(actor, site.region);
      const body = await readJsonBody(req);
      assertDualControlAndEsig(actor, rec.createdBy, getEsigPin(req, body), 'piezometer telemetry integrity sign-off');

      const candidate = {
        ...rec,
        readingValue: body.readingValue !== undefined ? Number(body.readingValue) : rec.readingValue,
        sensorSignatureValid:
          body.sensorSignatureValid !== undefined ? Boolean(body.sensorSignatureValid) : rec.sensorSignatureValid,
        flatlineDetected:
          body.flatlineDetected !== undefined ? Boolean(body.flatlineDetected) : rec.flatlineDetected,
      };
      const evalT = evaluateSensorTelemetry(candidate);
      if (!evalT.integrityPassed) {
        return sendJson(res, 409, {
          error: 'Cannot issue MSTL1 telemetry clearance while tamper, flatline, or TARP RED/EVAC is active',
          code: 'TELEMETRY_INTEGRITY_VIOLATION',
          issues: evalT.issues,
        });
      }

      const approved = store.mutate((s) => {
        const target = s.telemetryChecks.find((t) => t.id === checkId);
        target.readingValue = candidate.readingValue;
        target.sensorSignatureValid = candidate.sensorSignatureValid;
        target.flatlineDetected = candidate.flatlineDetected;
        target.tarpLevel = evalT.computedTarp;
        target.status = 'APPROVED';
        target.approvedBy = actor.id;
        target.approvedAt = new Date().toISOString();
        target.certificate = issueSignedCertificate(s, 'MSTL1', {
          checkId: target.id,
          siteId: target.siteId,
          sensorId: target.sensorId,
          tarpLevel: target.tarpLevel,
          readingValue: target.readingValue,
          approvedBy: actor.id,
        });
        appendAudit(s, actor, 'TELEMETRY_APPROVED', 'TELEMETRY', target.id, {
          certType: 'MSTL1',
          jti: target.certificate.jti,
        }, site.region);
        return target;
      });
      return sendJson(res, 200, approved);
    }

    // EoR / ITRB Audits
    if (method === 'GET' && pathname === '/api/audits') {
      assertPermission(actor, 'audits:read');
      const siteFilter = urlObj.searchParams.get('siteId');
      const audits = (state.audits || []).filter((a) => !siteFilter || a.siteId === siteFilter);
      return sendJson(res, 200, { audits });
    }

    if (method === 'POST' && pathname === '/api/audits') {
      assertPermission(actor, 'audits:write');
      const body = await readJsonBody(req);
      const site = findSiteOr404(state, body.siteId);
      assertRegionAccess(actor, site.region);
      const created = store.mutate((s) => {
        const rec = {
          id: randomId('aud'),
          siteId: site.id,
          auditType: String(body.auditType || 'GISTM_DSR_AND_IEC62443').toUpperCase(),
          auditorFirm: String(body.auditorFirm || site.eorFirm).trim(),
          openCriticalFindings: Math.max(0, Number(body.openCriticalFindings || 0)),
          safetyFactorVerified: Number(body.safetyFactorVerified || 1.55),
          nextDueAt: body.nextDueAt || new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString(),
          status: 'PENDING_APPROVAL',
          createdBy: actor.id,
          approvedBy: null,
          approvedAt: null,
          certificate: null,
          createdAt: new Date().toISOString(),
        };
        s.audits.push(rec);
        appendAudit(s, actor, 'EOR_AUDIT_RECORDED', 'AUDIT', rec.id, {
          siteId: site.id,
          openCriticalFindings: rec.openCriticalFindings,
        }, site.region);
        return rec;
      });
      return sendJson(res, 201, created);
    }

    const auditApproveMatch = pathname.match(/^\/api\/audits\/([^/]+)\/approve$/);
    if (method === 'POST' && auditApproveMatch) {
      assertPermission(actor, 'audits:approve');
      const auditId = decodeURIComponent(auditApproveMatch[1]);
      const audit = (state.audits || []).find((a) => a.id === auditId);
      if (!audit) return sendJson(res, 404, { error: 'Audit not found', code: 'AUDIT_NOT_FOUND' });
      const site = findSiteOr404(state, audit.siteId);
      assertRegionAccess(actor, site.region);
      const body = await readJsonBody(req);
      assertDualControlAndEsig(actor, audit.createdBy, getEsigPin(req, body), 'EoR/ITRB dam safety audit approval');

      const openCritical =
        body.openCriticalFindings !== undefined ? Number(body.openCriticalFindings) : Number(audit.openCriticalFindings);
      const sf =
        body.safetyFactorVerified !== undefined ? Number(body.safetyFactorVerified) : Number(audit.safetyFactorVerified);
      if (openCritical > 0 || sf < 1.3) {
        return sendJson(res, 409, {
          error: 'Cannot approve EoR/ITRB audit with open critical findings or Factor of Safety < 1.30',
          code: 'AUDIT_DEFECTS_OPEN',
        });
      }

      const approved = store.mutate((s) => {
        const target = s.audits.find((a) => a.id === auditId);
        target.openCriticalFindings = openCritical;
        target.safetyFactorVerified = sf;
        target.status = 'APPROVED';
        target.approvedBy = actor.id;
        target.approvedAt = new Date().toISOString();
        target.certificate = issueSignedCertificate(s, 'MSAU1', {
          auditId: target.id,
          siteId: target.siteId,
          auditType: target.auditType,
          openCriticalFindings: target.openCriticalFindings,
          safetyFactorVerified: target.safetyFactorVerified,
          approvedBy: actor.id,
        });
        appendAudit(s, actor, 'EOR_AUDIT_APPROVED', 'AUDIT', target.id, {
          certType: 'MSAU1',
          jti: target.certificate.jti,
        }, site.region);
        return target;
      });
      return sendJson(res, 200, approved);
    }

    // MSHA §50.10 / GISTM TARP / OT Cyber Incidents
    if (method === 'GET' && pathname === '/api/incidents') {
      assertPermission(actor, 'incidents:read');
      const siteFilter = urlObj.searchParams.get('siteId');
      const incidents = (state.incidents || []).filter((i) => !siteFilter || i.siteId === siteFilter);
      return sendJson(res, 200, { incidents });
    }

    if (method === 'POST' && pathname === '/api/incidents') {
      assertPermission(actor, 'incidents:write');
      const body = await readJsonBody(req);
      const site = findSiteOr404(state, body.siteId);
      assertRegionAccess(actor, site.region);
      const typeKey = String(body.type || 'MSHA_IMPOUNDMENT_EMERGENCY').toUpperCase();
      const deadlineSpec = INCIDENT_DEADLINES[typeKey];
      if (!deadlineSpec) {
        return sendJson(res, 400, { error: `Unknown incident type "${typeKey}"`, code: 'INVALID_INCIDENT_TYPE' });
      }
      const detectedMs = body.detectedAt ? Date.parse(body.detectedAt) : Date.now();
      const initialDue = new Date(detectedMs + deadlineSpec.initialNoticeMinutes * 60 * 1000).toISOString();
      const followUpDue = new Date(detectedMs + deadlineSpec.followUpHours * 60 * 60 * 1000).toISOString();

      const created = store.mutate((s) => {
        const rec = {
          id: randomId('inc'),
          siteId: site.id,
          type: typeKey,
          statute: deadlineSpec.statute,
          regulator: deadlineSpec.regulator,
          severity: String(body.severity || 'CRITICAL').toUpperCase(),
          summary: String(body.summary || 'Mine safety / OT incident reported').trim(),
          detectedAt: new Date(detectedMs).toISOString(),
          initialNoticeDueAt: initialDue,
          followUpDueAt: followUpDue,
          initialNotifiedAt: null,
          mshaEventNumber: null,
          rootCause: null,
          correctiveAction: null,
          status: 'OPEN',
          createdBy: actor.id,
          closedBy: null,
          closedAt: null,
          certificate: null,
        };
        s.incidents.push(rec);
        appendAudit(s, actor, 'INCIDENT_OPENED', 'INCIDENT', rec.id, {
          siteId: site.id,
          type: rec.type,
          initialNoticeDueAt: rec.initialNoticeDueAt,
        }, site.region);
        return rec;
      });
      emitEvent('incident.opened', { incidentId: created.id, siteId: site.id, type: created.type }, site.region);
      return sendJson(res, 201, created);
    }

    const incNotifyMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/notify$/);
    if (method === 'POST' && incNotifyMatch) {
      assertPermission(actor, 'incidents:write');
      const incId = decodeURIComponent(incNotifyMatch[1]);
      const inc = (state.incidents || []).find((i) => i.id === incId);
      if (!inc) return sendJson(res, 404, { error: 'Incident not found', code: 'INCIDENT_NOT_FOUND' });
      const site = findSiteOr404(state, inc.siteId);
      assertRegionAccess(actor, site.region);
      const body = await readJsonBody(req);
      const updated = store.mutate((s) => {
        const target = s.incidents.find((i) => i.id === incId);
        target.initialNotifiedAt = new Date().toISOString();
        target.mshaEventNumber = String(body.mshaEventNumber || `MSHA-${Date.now().toString().slice(-6)}`);
        target.status = 'NOTIFIED';
        appendAudit(s, actor, 'INCIDENT_REGULATOR_NOTIFIED', 'INCIDENT', target.id, {
          mshaEventNumber: target.mshaEventNumber,
        }, site.region);
        return target;
      });
      return sendJson(res, 200, updated);
    }

    const incCloseMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/);
    if (method === 'POST' && incCloseMatch) {
      assertPermission(actor, 'incidents:close');
      const incId = decodeURIComponent(incCloseMatch[1]);
      const inc = (state.incidents || []).find((i) => i.id === incId);
      if (!inc) return sendJson(res, 404, { error: 'Incident not found', code: 'INCIDENT_NOT_FOUND' });
      const site = findSiteOr404(state, inc.siteId);
      assertRegionAccess(actor, site.region);
      const body = await readJsonBody(req);
      assertDualControlAndEsig(actor, inc.createdBy, getEsigPin(req, body), 'incident closure & MSIN1 certificate');
      if (!body.rootCause || !body.correctiveAction) {
        return sendJson(res, 400, { error: 'rootCause and correctiveAction are required to close incident', code: 'VALIDATION_ERROR' });
      }
      const closed = store.mutate((s) => {
        const target = s.incidents.find((i) => i.id === incId);
        target.rootCause = String(body.rootCause).trim();
        target.correctiveAction = String(body.correctiveAction).trim();
        if (!target.initialNotifiedAt) target.initialNotifiedAt = new Date().toISOString();
        target.status = 'CLOSED';
        target.closedBy = actor.id;
        target.closedAt = new Date().toISOString();
        target.certificate = issueSignedCertificate(s, 'MSIN1', {
          incidentId: target.id,
          siteId: target.siteId,
          type: target.type,
          mshaEventNumber: target.mshaEventNumber,
          closedBy: actor.id,
        });
        appendAudit(s, actor, 'INCIDENT_CLOSED', 'INCIDENT', target.id, {
          certType: 'MSIN1',
          jti: target.certificate.jti,
        }, site.region);
        return target;
      });
      emitEvent('incident.closed', { incidentId: closed.id, siteId: site.id }, site.region);
      return sendJson(res, 200, closed);
    }

    // Contractors / EoR / OEM Vendors
    if (method === 'GET' && pathname === '/api/vendors') {
      assertPermission(actor, 'vendors:read');
      const siteFilter = urlObj.searchParams.get('siteId');
      const vendors = (state.vendors || []).filter((v) => !siteFilter || v.siteId === siteFilter);
      return sendJson(res, 200, { vendors });
    }

    if (method === 'POST' && pathname === '/api/vendors') {
      assertPermission(actor, 'vendors:write');
      const body = await readJsonBody(req);
      const site = findSiteOr404(state, body.siteId);
      assertRegionAccess(actor, site.region);
      if (!body.vendorName || !body.roleType) {
        return sendJson(res, 400, { error: 'vendorName and roleType are required', code: 'VALIDATION_ERROR' });
      }
      const created = store.mutate((s) => {
        const rec = {
          id: randomId('vnd'),
          siteId: site.id,
          vendorName: String(body.vendorName).trim(),
          roleType: String(body.roleType).trim().toUpperCase(),
          iec62443Certified: Boolean(body.iec62443Certified),
          uncontrolledRemoteAccess: Boolean(body.uncontrolledRemoteAccess),
          status: 'PENDING_REVIEW',
          createdBy: actor.id,
          approvedBy: null,
          approvedAt: null,
          certificate: null,
          createdAt: new Date().toISOString(),
        };
        s.vendors.push(rec);
        appendAudit(s, actor, 'VENDOR_REGISTERED', 'VENDOR', rec.id, {
          siteId: site.id,
          vendorName: rec.vendorName,
        }, site.region);
        return rec;
      });
      return sendJson(res, 201, created);
    }

    const vendorApproveMatch = pathname.match(/^\/api\/vendors\/([^/]+)\/approve$/);
    if (method === 'POST' && vendorApproveMatch) {
      assertPermission(actor, 'vendors:approve');
      const vendorId = decodeURIComponent(vendorApproveMatch[1]);
      const vendor = (state.vendors || []).find((v) => v.id === vendorId);
      if (!vendor) return sendJson(res, 404, { error: 'Vendor not found', code: 'VENDOR_NOT_FOUND' });
      const site = findSiteOr404(state, vendor.siteId);
      assertRegionAccess(actor, site.region);
      const body = await readJsonBody(req);
      assertDualControlAndEsig(actor, vendor.createdBy, getEsigPin(req, body), 'contractor/OEM clearance');
      if (vendor.uncontrolledRemoteAccess) {
        return sendJson(res, 409, {
          error: 'Cannot approve contractor with uncontrolled direct OT remote access',
          code: 'VENDOR_REMOTE_ACCESS_VIOLATION',
        });
      }
      const approved = store.mutate((s) => {
        const target = s.vendors.find((v) => v.id === vendorId);
        target.status = 'APPROVED';
        target.approvedBy = actor.id;
        target.approvedAt = new Date().toISOString();
        target.certificate = issueSignedCertificate(s, 'MSVN1', {
          vendorId: target.id,
          siteId: target.siteId,
          vendorName: target.vendorName,
          roleType: target.roleType,
          approvedBy: actor.id,
        });
        appendAudit(s, actor, 'VENDOR_APPROVED', 'VENDOR', target.id, {
          certType: 'MSVN1',
          jti: target.certificate.jti,
        }, site.region);
        return target;
      });
      return sendJson(res, 200, approved);
    }

    // Time-Bounded Waivers (with Non-Waivable Statutory Safety Guard)
    if (method === 'GET' && pathname === '/api/waivers') {
      assertPermission(actor, 'waivers:read');
      const siteFilter = urlObj.searchParams.get('siteId');
      const waivers = (state.waivers || []).filter((w) => !siteFilter || w.siteId === siteFilter);
      return sendJson(res, 200, { waivers });
    }

    if (method === 'POST' && pathname === '/api/waivers') {
      assertPermission(actor, 'waivers:write');
      const body = await readJsonBody(req);
      const site = findSiteOr404(state, body.siteId);
      assertRegionAccess(actor, site.region);
      const controlCode = String(body.controlCode || '').toUpperCase();
      if (NON_WAIVABLE_CONTROLS.has(controlCode)) {
        return sendJson(res, 403, {
          error: `Control "${controlCode}" is a non-waivable GISTM/MSHA/ISO 17757 statutory safety control`,
          code: 'STATUTORY_SAFETY_NON_WAIVABLE',
        });
      }
      const ctrlExists = (site.controls || []).some((c) => c.code === controlCode);
      if (!ctrlExists) {
        return sendJson(res, 404, { error: `Control "${controlCode}" not found on site`, code: 'CONTROL_NOT_FOUND' });
      }
      const durationDays = Math.min(90, Math.max(1, Number(body.durationDays || 30)));
      const created = store.mutate((s) => {
        const rec = {
          id: randomId('wav'),
          siteId: site.id,
          controlCode,
          justification: String(body.justification || 'Compensating control active during maintenance window').trim(),
          durationDays,
          expiresAt: new Date(Date.now() + durationDays * 24 * 60 * 60 * 1000).toISOString(),
          status: 'PENDING_APPROVAL',
          createdBy: actor.id,
          approvedBy: null,
          approvedAt: null,
          certificate: null,
          createdAt: new Date().toISOString(),
        };
        s.waivers.push(rec);
        appendAudit(s, actor, 'WAIVER_REQUESTED', 'WAIVER', rec.id, {
          siteId: site.id,
          controlCode: rec.controlCode,
          durationDays,
        }, site.region);
        return rec;
      });
      return sendJson(res, 201, created);
    }

    const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
    if (method === 'POST' && waiverApproveMatch) {
      assertPermission(actor, 'waivers:approve');
      const waiverId = decodeURIComponent(waiverApproveMatch[1]);
      const waiver = (state.waivers || []).find((w) => w.id === waiverId);
      if (!waiver) return sendJson(res, 404, { error: 'Waiver not found', code: 'WAIVER_NOT_FOUND' });
      const site = findSiteOr404(state, waiver.siteId);
      assertRegionAccess(actor, site.region);
      const body = await readJsonBody(req);
      assertDualControlAndEsig(actor, waiver.createdBy, getEsigPin(req, body), 'time-bounded waiver approval');
      const approved = store.mutate((s) => {
        const target = s.waivers.find((w) => w.id === waiverId);
        target.status = 'APPROVED';
        target.approvedBy = actor.id;
        target.approvedAt = new Date().toISOString();
        target.certificate = issueSignedCertificate(s, 'MSWA1', {
          waiverId: target.id,
          siteId: target.siteId,
          controlCode: target.controlCode,
          expiresAt: target.expiresAt,
          approvedBy: actor.id,
        });
        appendAudit(s, actor, 'WAIVER_APPROVED', 'WAIVER', target.id, {
          certType: 'MSWA1',
          jti: target.certificate.jti,
        }, site.region);
        return target;
      });
      return sendJson(res, 200, approved);
    }

    // 15-Year AES-256-GCM EoR Evidence Vault
    if (method === 'GET' && pathname === '/api/vault') {
      assertPermission(actor, 'vault:read');
      const siteFilter = urlObj.searchParams.get('siteId');
      const items = (state.vaultItems || [])
        .filter((v) => !siteFilter || v.siteId === siteFilter)
        .map(sanitizeVaultMetadata);
      return sendJson(res, 200, { items });
    }

    if (method === 'POST' && pathname === '/api/vault') {
      assertPermission(actor, 'vault:write');
      const body = await readJsonBody(req);
      const site = findSiteOr404(state, body.siteId);
      assertRegionAccess(actor, site.region);
      if (!body.title || body.content === undefined) {
        return sendJson(res, 400, { error: 'title and content are required', code: 'VALIDATION_ERROR' });
      }
      const created = store.mutate((s) => {
        const meta = encryptVaultItem(s, {
          siteId: site.id,
          title: body.title,
          category: body.category,
          classification: body.classification,
          content: body.content,
          actor,
        });
        appendAudit(s, actor, 'VAULT_ARTIFACT_SEALED', 'VAULT', meta.id, {
          siteId: site.id,
          plaintextSha256: meta.plaintextSha256,
        }, site.region);
        return meta;
      });
      return sendJson(res, 201, created);
    }

    if (method === 'POST' && pathname === '/api/vault/rotate') {
      assertPermission(actor, 'vault:rotate');
      const body = await readJsonBody(req);
      assertDualControlAndEsig(actor, null, getEsigPin(req, body), 'vault master key rotation');
      const rotated = store.mutate((s) => {
        const r = rotateVaultMasterKey(s, actor);
        appendAudit(s, actor, 'VAULT_MASTER_KEY_ROTATED', 'VAULT', `v${r.newKeyVersion}`, r);
        return r;
      });
      return sendJson(res, 200, rotated);
    }

    const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
    if (method === 'POST' && vaultDecryptMatch) {
      assertPermission(actor, 'vault:decrypt');
      const id = decodeURIComponent(vaultDecryptMatch[1]);
      const result = decryptVaultItem(state, id);
      const site = findSiteOr404(state, result.metadata.siteId);
      assertRegionAccess(actor, site.region);
      store.mutate((s) => {
        appendAudit(s, actor, 'VAULT_ARTIFACT_DECRYPTED', 'VAULT', id, { siteId: site.id }, site.region);
      });
      return sendJson(res, 200, result);
    }

    const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/hold$/);
    if (method === 'POST' && vaultHoldMatch) {
      assertPermission(actor, 'vault:hold');
      const id = decodeURIComponent(vaultHoldMatch[1]);
      const body = await readJsonBody(req);
      const updated = store.mutate((s) => {
        const meta = setVaultLegalHold(s, id, body.enabled !== false, body.reason, actor);
        appendAudit(s, actor, 'VAULT_LEGAL_HOLD_SET', 'VAULT', id, { legalHold: meta.legalHold });
        return meta;
      });
      return sendJson(res, 200, updated);
    }

    const vaultDeleteMatch = pathname.match(/^\/api\/vault\/([^/]+)$/);
    if (method === 'DELETE' && vaultDeleteMatch) {
      assertPermission(actor, 'vault:shred');
      const id = decodeURIComponent(vaultDeleteMatch[1]);
      const shredded = store.mutate((s) => {
        const meta = shredVaultItem(s, id, actor);
        appendAudit(s, actor, 'VAULT_ARTIFACT_SHREDDED', 'VAULT', id, {});
        return meta;
      });
      return sendJson(res, 200, shredded);
    }

    // Portal Link Administration
    if (method === 'GET' && pathname === '/api/portal/links') {
      assertPermission(actor, 'portal:admin');
      const links = (state.portalLinks || []).map((l) => ({
        id: l.id,
        siteId: l.siteId,
        label: l.label,
        audience: l.audience,
        active: l.active,
        createdBy: l.createdBy,
        createdAt: l.createdAt,
      }));
      return sendJson(res, 200, { links });
    }

    if (method === 'POST' && pathname === '/api/portal/links') {
      assertPermission(actor, 'portal:admin');
      const body = await readJsonBody(req);
      const site = findSiteOr404(state, body.siteId);
      assertRegionAccess(actor, site.region);
      const pin = String(body.pin || '654321');
      if (pin.length < 6) {
        return sendJson(res, 400, { error: 'Portal PIN must be at least 6 characters', code: 'WEAK_PIN' });
      }
      const created = store.mutate((s) => {
        const rec = {
          id: randomId('plink'),
          siteId: site.id,
          label: String(body.label || 'EoR / MSHA External Review Portal').trim(),
          audience: String(body.audience || 'EOR_AND_REGULATOR').toUpperCase(),
          pinHash: hashSecretPin(pin),
          active: true,
          createdBy: actor.id,
          createdAt: new Date().toISOString(),
        };
        s.portalLinks.push(rec);
        appendAudit(s, actor, 'PORTAL_LINK_CREATED', 'PORTAL_LINK', rec.id, { siteId: site.id }, site.region);
        return rec;
      });
      return sendJson(res, 201, {
        id: created.id,
        siteId: created.siteId,
        label: created.label,
        audience: created.audience,
        active: created.active,
        createdAt: created.createdAt,
      });
    }

    const portalLinkRevokeMatch = pathname.match(/^\/api\/portal\/links\/([^/]+)\/revoke$/);
    if (method === 'POST' && portalLinkRevokeMatch) {
      assertPermission(actor, 'portal:admin');
      const linkId = decodeURIComponent(portalLinkRevokeMatch[1]);
      const link = (state.portalLinks || []).find((l) => l.id === linkId);
      if (!link) return sendJson(res, 404, { error: 'Portal link not found', code: 'PORTAL_LINK_NOT_FOUND' });
      store.mutate((s) => {
        const target = s.portalLinks.find((l) => l.id === linkId);
        target.active = false;
        appendAudit(s, actor, 'PORTAL_LINK_REVOKED', 'PORTAL_LINK', linkId, { siteId: target.siteId });
      });
      return sendJson(res, 200, { id: linkId, active: false });
    }

    // Webhooks
    if (method === 'GET' && pathname === '/api/webhooks') {
      assertPermission(actor, 'webhooks:read');
      return sendJson(res, 200, { webhooks: (state.webhooks || []).map(sanitizeWebhook) });
    }

    if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
      assertPermission(actor, 'webhooks:read');
      return sendJson(res, 200, { deliveries: state.webhookDeliveries || [] });
    }

    if (method === 'POST' && pathname === '/api/webhooks') {
      assertPermission(actor, 'webhooks:write');
      const body = await readJsonBody(req);
      const created = store.mutate((s) => {
        const wh = registerWebhook(
          s,
          {
            url: body.url,
            events: body.events,
            secret: body.secret,
            previousSecret: body.previousSecret,
            description: body.description,
            actor,
          },
          { allowLoopback: allowLoopbackWebhooks }
        );
        appendAudit(s, actor, 'WEBHOOK_REGISTERED', 'WEBHOOK', wh.id, { url: wh.url });
        return wh;
      });
      return sendJson(res, 201, created);
    }

    // Raw UTF-8 BOM Formula-Safe CSV Exports
    if (method === 'GET' && pathname === '/api/exports/sites.csv') {
      assertPermission(actor, 'exports:read');
      return sendText(res, 200, exportSitesCsv(state, actor.regionScope), 'text/csv; charset=utf-8', {
        'Content-Disposition': 'attachment; filename="minesecforge-sites.csv"',
      });
    }

    if (method === 'GET' && pathname === '/api/exports/fleets.csv') {
      assertPermission(actor, 'exports:read');
      return sendText(res, 200, exportFleetsCsv(state, urlObj.searchParams.get('siteId')), 'text/csv; charset=utf-8', {
        'Content-Disposition': 'attachment; filename="minesecforge-fleets.csv"',
      });
    }

    if (method === 'GET' && pathname === '/api/exports/telemetry.csv') {
      assertPermission(actor, 'exports:read');
      return sendText(res, 200, exportTelemetryCsv(state, urlObj.searchParams.get('siteId')), 'text/csv; charset=utf-8', {
        'Content-Disposition': 'attachment; filename="minesecforge-telemetry.csv"',
      });
    }

    // Audit Log & Signing Key Rotation
    if (method === 'GET' && pathname === '/api/audit') {
      assertPermission(actor, 'audit:read');
      return sendJson(res, 200, { entries: state.auditLog || [] });
    }

    if (method === 'GET' && pathname === '/api/audit/verify') {
      assertPermission(actor, 'audit:read');
      return sendJson(res, 200, verifyAuditChain(state.auditLog));
    }

    if (method === 'POST' && pathname === '/api/keys/rotate') {
      assertPermission(actor, 'keys:rotate');
      const body = await readJsonBody(req);
      assertDualControlAndEsig(actor, null, getEsigPin(req, body), 'Ed25519 JWKS signing key rotation');
      const rotated = store.mutate((s) => {
        const nextKey = rotateSigningKey(s, actor);
        appendAudit(s, actor, 'SIGNING_KEY_ROTATED', 'JWKS', nextKey.kid, { status: nextKey.status });
        return nextKey;
      });
      return sendJson(res, 200, { kid: rotated.kid, status: rotated.status, jwks: exportJwks(state) });
    }

    return sendJson(res, 404, { error: `Route ${method} ${pathname} not found`, code: 'NOT_FOUND' });
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      const status = Number(err.status) || 500;
      const code = err.code || 'INTERNAL_ERROR';
      if (!res.headersSent) {
        sendJson(res, status, { error: err.message || 'Internal server error', code });
      }
    });
  });

  function shutdown() {
    return new Promise((resolve) => {
      sseHub.closeAll();
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections();
      }
      server.close(() => resolve());
    });
  }

  return { server, store, sseHub, shutdown, close: shutdown };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3123);
  const dataFile = process.env.MINESECFORGE_DATA || path.join(__dirname, '..', 'data', 'minesecforge-state.json');
  const allowLoopbackWebhooks = process.env.ALLOW_LOOPBACK_WEBHOOKS === 'true';
  const app = createServer({ dataFile, allowLoopbackWebhooks });
  app.server.listen(port, '127.0.0.1', () => {
    console.log(`MineSecForge Studio listening on http://127.0.0.1:${port}`);
  });
}

module.exports = { createServer };
