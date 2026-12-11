'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const {
  randomId,
  assertNoPrototypePollution,
  hasPermission,
  canAccessRegion,
  actorLabel,
  securityHeaders,
  getJwks,
  rotateSigningKeys,
  verifyCertificateWithJwks,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  appendAudit,
  verifyAuditChain,
} = require('./security');
const {
  validateGtin14,
  buildGs1DigitalLink,
  generateGs1QrSvg,
  evaluateCarbonFootprint,
  evaluateRecycledContent,
  evaluateRecyclingReport,
} = require('./battery-engine');
const {
  registerPartner,
  registerBattery,
  recordBmsTelemetry,
  submitCarbonDeclaration,
  certifyCarbonDeclaration,
  submitRecycledDeclaration,
  certifyRecycledDeclaration,
  submitRecyclingReport,
  compileDigitalPassport,
  certifyDigitalPassport,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  setRegionFreeze,
  evaluateMarketGate,
  projectPassportForTier,
  runPostureRadar,
  computeOverview,
} = require('./passport-engine');
const {
  ensureVaultState,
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
  exportPassportsCsv,
  exportCarbonCsv,
  exportRecycledCsv,
  exportDinSpec99100JsonLd,
  exportEuDocHtml,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml; charset=utf-8',
};

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function sendText(res, status, contentType, text, extraHeaders = {}) {
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(text);
}

function serveStatic(res, relPath) {
  const fullPath = path.join(PUBLIC_DIR, relPath);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
    return sendJson(res, 404, { error: 'Static asset not found', code: 'NOT_FOUND' });
  }
  const ext = path.extname(fullPath);
  const content = fs.readFileSync(fullPath);
  res.writeHead(200, {
    ...securityHeaders(),
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'Cache-Control': 'no-cache',
  });
  res.end(content);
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
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        const parsed = JSON.parse(raw);
        assertNoPrototypePollution(parsed);
        return resolve(parsed);
      } catch (err) {
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(err);
        const parseErr = new Error('Invalid JSON request body');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        return reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

function createApp(options = {}) {
  const dataFile = options.dataFile !== undefined ? options.dataFile : path.join(__dirname, '..', 'data', 'batteryforge.json');
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  function authenticateApiKey(req) {
    const state = store.getState();
    const key =
      req.headers['x-api-key'] ||
      (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
        ? req.headers.authorization.slice(7).trim()
        : null);
    if (!key) return null;
    return state.apiKeys?.[key] || null;
  }

  function requireAuth(req, perm) {
    const actor = authenticateApiKey(req);
    if (!actor) {
      const err = new Error('Missing or invalid X-Api-Key');
      err.status = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    if (perm && !hasPermission(actor, perm)) {
      const err = new Error(`Role ${actor.role} lacks permission: ${perm}`);
      err.status = 403;
      err.code = 'FORBIDDEN_ROLE';
      throw err;
    }
    return actor;
  }

  function requireRegion(actor, regionCode) {
    if (!canAccessRegion(actor, regionCode)) {
      const err = new Error(`Region scope violation: actor cannot access ${regionCode}`);
      err.status = 403;
      err.code = 'REGION_SCOPE_FORBIDDEN';
      throw err;
    }
  }

  function authenticatePortal(req) {
    const state = store.getState();
    const token =
      req.headers['x-portal-token'] ||
      (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
        ? req.headers.authorization.slice(7).trim()
        : null);
    const check = verifyPortalToken(state, token);
    if (!check.valid) {
      const err = new Error(`Portal authentication failed: ${check.code}`);
      err.status = 401;
      err.code = check.code;
      throw err;
    }
    return check.payload;
  }

  async function emitDomainEvent(eventName, payload) {
    sseHub.broadcast(eventName, payload);
    const state = store.getState();
    await dispatchEvent(state, eventName, payload, { allowLocalhost: allowLocalhostWebhooks });
    store.save();
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://127.0.0.1');
      const pathname = url.pathname;
      const method = req.method.toUpperCase();

      // --- Static Routes ---
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) return serveStatic(res, 'index.html');
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) return serveStatic(res, 'portal.html');
      if (method === 'GET' && pathname === '/styles.css') return serveStatic(res, 'styles.css');
      if (method === 'GET' && pathname === '/app.js') return serveStatic(res, 'app.js');
      if (method === 'GET' && pathname === '/portal.js') return serveStatic(res, 'portal.js');
      if (method === 'GET' && pathname === '/widget.js') return serveStatic(res, 'widget.js');

      // --- Public Zero-Auth Routes ---
      if (method === 'GET' && pathname === '/api/health') {
        const state = store.getState();
        return sendJson(res, 200, {
          ok: true,
          product: state.meta.product,
          version: state.meta.version,
          regulation: state.meta.regulation,
          passportDeadline: state.meta.passportDeadline,
          batteries: state.batteries.length,
          partners: state.partners.length,
          passports: state.passports.length,
          auditEntries: state.auditLog.length,
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(store.getState()));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const state = store.getState();
        const year = Number(url.searchParams.get('year') || 2026);
        const ov = computeOverview(state, null, year, () => true);
        return sendJson(res, 200, {
          product: 'BatteryForge',
          regulation: 'EU 2023/1542',
          reportingYear: year,
          totalBatteries: ov.kpis.totalBatteries,
          marketGatePassed: ov.kpis.marketGatePassed,
          complianceRatePct: ov.kpis.complianceRatePct,
          certifiedPassports: ov.kpis.certifiedPassports,
          classDistribution: ov.classDistribution,
        });
      }

      // Annex XIII Tier-1 Public QR Scan Projection (Zero internal PII / supplier / BMS leakage)
      const pubPassMatch = pathname.match(/^\/api\/public\/passports\/([^/]+)$/);
      if (method === 'GET' && pubPassMatch) {
        const ubi = decodeURIComponent(pubPassMatch[1]);
        const view = projectPassportForTier(store.getState(), ubi, 'PUBLIC');
        return sendJson(res, 200, view);
      }

      const pubQrMatch = pathname.match(/^\/api\/public\/qr\/([^/]+)$/);
      if (method === 'GET' && pubQrMatch) {
        const ubi = decodeURIComponent(pubQrMatch[1]);
        const state = store.getState();
        const bat = state.batteries.find((b) => b.ubi === ubi || b.id === ubi);
        if (!bat) return sendJson(res, 404, { error: 'Battery not found', code: 'BATTERY_NOT_FOUND' });
        const svg = generateGs1QrSvg(bat.gs1DigitalLink, { pixelSize: 8, title: `BatteryForge QR ${bat.ubi}` });
        return sendText(res, 200, 'image/svg+xml; charset=utf-8', svg);
      }

      if (method === 'GET' && pathname === '/metrics') {
        const state = store.getState();
        const ov = computeOverview(state, null, 2026, () => true);
        const lines = [
          '# HELP batteryforge_batteries_total Total registered battery models/packs',
          '# TYPE batteryforge_batteries_total gauge',
          `batteryforge_batteries_total ${ov.kpis.totalBatteries}`,
          '# HELP batteryforge_gate_passed_total Batteries passing EU 2023/1542 Market Gate',
          '# TYPE batteryforge_gate_passed_total gauge',
          `batteryforge_gate_passed_total ${ov.kpis.marketGatePassed}`,
          '# HELP batteryforge_gate_blocked_total Batteries blocked by EU 2023/1542 Market Gate',
          '# TYPE batteryforge_gate_blocked_total gauge',
          `batteryforge_gate_blocked_total ${ov.kpis.marketGateBlocked}`,
          '# HELP batteryforge_passports_certified_total Certified Digital Battery Passports (BPDP1)',
          '# TYPE batteryforge_passports_certified_total gauge',
          `batteryforge_passports_certified_total ${ov.kpis.certifiedPassports}`,
          '# HELP batteryforge_audit_chain_entries_total SHA-256 audit ledger length',
          '# TYPE batteryforge_audit_chain_entries_total counter',
          `batteryforge_audit_chain_entries_total ${state.auditLog.length}`,
        ];
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', lines.join('\n') + '\n');
      }

      // --- Zero-Leakage Partner Portal Routes (Cell Supplier & Authorized Recycler) ---
      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const state = store.getState();
        const invite = (state.portalInvites || []).find((i) => i.id === body.inviteId && i.active);
        if (!invite || !verifyPin(body.pin, invite.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid portal invite or PIN', code: 'INVALID_PORTAL_CREDENTIALS' });
        }
        const issued = issuePortalToken(state, {
          inviteId: invite.id,
          partnerId: invite.partnerId,
          partnerName: invite.partnerName,
          partnerType: invite.partnerType,
          regionCode: invite.regionCode,
          email: invite.contactEmail,
        });
        appendAudit(state, {
          action: 'portal.login',
          actor: { id: invite.partnerId, email: invite.contactEmail, role: invite.partnerType },
          regionCode: invite.regionCode,
          targetId: invite.id,
          details: { partnerType: invite.partnerType, jti: issued.jti },
        });
        store.save();
        return sendJson(res, 200, {
          token: issued.token,
          jti: issued.jti,
          expiresAt: issued.expiresAt,
          partner: {
            partnerId: invite.partnerId,
            partnerName: invite.partnerName,
            partnerType: invite.partnerType,
            regionCode: invite.regionCode,
          },
        });
      }

      if (method === 'GET' && pathname === '/api/portal/session') {
        const claims = authenticatePortal(req);
        const state = store.getState();
        const partner = (state.partners || []).find((p) => p.id === claims.partnerId);
        // Zero-leakage: Cell Suppliers only see batteries linked to them; Authorized Recyclers see Tier-2 summaries
        const assignedBatteries =
          claims.partnerType === 'CELL_SUPPLIER'
            ? (state.batteries || [])
                .filter((b) => b.supplierId === claims.partnerId)
                .map((b) => ({
                  id: b.id,
                  ubi: b.ubi,
                  modelName: b.modelName,
                  category: b.category,
                  chemistry: b.chemistry,
                  ratedCapacityWh: b.ratedCapacityWh,
                  ratedCapacityKwh: b.ratedCapacityKwh,
                }))
            : (state.batteries || []).map((b) => ({
                id: b.id,
                ubi: b.ubi,
                modelName: b.modelName,
                category: b.category,
                chemistry: b.chemistry,
                sohBps: b.bmsTelemetry.sohBps,
                lifecycleStatus: b.bmsTelemetry.status,
                dismantlingManualRef: b.dismantling.manualRef,
              }));
        const myRecyclingReports = (state.recyclingReports || []).filter((r) => r.partnerId === claims.partnerId);
        return sendJson(res, 200, {
          session: {
            partnerId: claims.partnerId,
            partnerName: claims.partnerName,
            partnerType: claims.partnerType,
            regionCode: claims.regionCode,
            jti: claims.jti,
          },
          partnerStatus: partner?.status || 'VERIFIED',
          assignedBatteries,
          recyclingReports: myRecyclingReports,
        });
      }

      // Annex XIII Tier-2 (LEGITIMATE_INTEREST) Passport access for Authorized Recyclers / Partners
      const portalPassMatch = pathname.match(/^\/api\/portal\/passport\/([^/]+)$/);
      if (method === 'GET' && portalPassMatch) {
        const claims = authenticatePortal(req);
        const ubi = decodeURIComponent(portalPassMatch[1]);
        const state = store.getState();
        const bat = state.batteries.find((b) => b.ubi === ubi || b.id === ubi);
        if (!bat) return sendJson(res, 404, { error: 'Battery not found', code: 'BATTERY_NOT_FOUND' });
        if (claims.partnerType === 'CELL_SUPPLIER' && bat.supplierId !== claims.partnerId) {
          return sendJson(res, 403, { error: 'Cross-supplier battery access forbidden', code: 'PARTNER_ISOLATION_FORBIDDEN' });
        }
        const tier2 = projectPassportForTier(state, bat.ubi, 'LEGITIMATE_INTEREST');
        return sendJson(res, 200, tier2);
      }

      // Cell Supplier submits Art. 7 Carbon or Art. 8 Recycled Content declaration via Portal
      if (method === 'POST' && pathname === '/api/portal/declarations') {
        const claims = authenticatePortal(req);
        if (claims.partnerType !== 'CELL_SUPPLIER') {
          return sendJson(res, 403, { error: 'Only CELL_SUPPLIER partners can submit material declarations', code: 'PORTAL_ROLE_FORBIDDEN' });
        }
        const body = await readJsonBody(req);
        const state = store.getState();
        const bat = (state.batteries || []).find((b) => b.id === body.batteryId || b.ubi === body.batteryId);
        if (!bat) return sendJson(res, 404, { error: 'Battery not found', code: 'BATTERY_NOT_FOUND' });
        if (bat.supplierId !== claims.partnerId) {
          return sendJson(res, 403, { error: 'Cross-supplier declaration submission forbidden', code: 'PARTNER_ISOLATION_FORBIDDEN' });
        }
        const portalActor = { id: claims.partnerId, email: claims.email, role: 'CELL_SUPPLIER' };
        let created;
        if (String(body.declarationType || 'CARBON').toUpperCase() === 'RECYCLED') {
          created = store.mutate((st) => submitRecycledDeclaration(st, portalActor, { ...body, batteryId: bat.id, supplierId: claims.partnerId }));
        } else {
          created = store.mutate((st) => submitCarbonDeclaration(st, portalActor, { ...body, batteryId: bat.id }));
        }
        await emitDomainEvent('portal.declaration_submitted', { partnerId: claims.partnerId, batteryId: bat.id, declarationId: created.id });
        return sendJson(res, 201, created);
      }

      // Authorized Recycler submits Art. 71 Recycling Efficiency & Recovery report via Portal
      if (method === 'POST' && pathname === '/api/portal/recycling') {
        const claims = authenticatePortal(req);
        if (claims.partnerType !== 'AUTHORIZED_RECYCLER') {
          return sendJson(res, 403, { error: 'Only AUTHORIZED_RECYCLER partners can submit Art. 71 recycling reports', code: 'PORTAL_ROLE_FORBIDDEN' });
        }
        const body = await readJsonBody(req);
        const portalActor = { id: claims.partnerId, email: claims.email, role: 'AUTHORIZED_RECYCLER' };
        const report = store.mutate((st) =>
          submitRecyclingReport(st, portalActor, { ...body, partnerId: claims.partnerId, regionCode: claims.regionCode })
        );
        await emitDomainEvent('recycling.report_submitted', { reportId: report.id, partnerId: claims.partnerId, compliant: report.compliant });
        return sendJson(res, 201, report);
      }

      // --- SSE Stream ---
      if (method === 'GET' && pathname === '/api/events') {
        const keyParam = url.searchParams.get('apiKey');
        if (keyParam && !req.headers['x-api-key']) req.headers['x-api-key'] = keyParam;
        requireAuth(req, 'overview:read');
        return sseHub.subscribe(req, res);
      }

      // --- Authenticated Internal API ---
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, 'overview:read');
        const year = Number(url.searchParams.get('year') || 2026);
        return sendJson(res, 200, computeOverview(store.getState(), actor, year, canAccessRegion));
      }

      // Stateless Validators
      if (method === 'POST' && pathname === '/api/tools/validate-gtin') {
        requireAuth(req, 'batteries:read');
        const body = await readJsonBody(req);
        const check = validateGtin14(body.gtin14);
        if (check.valid && (body.serialNumber || body.batchNumber)) {
          const link = buildGs1DigitalLink(body);
          return sendJson(res, 200, { ...check, digitalLinkUri: link.digitalLinkUri });
        }
        return sendJson(res, 200, check);
      }

      if (method === 'POST' && pathname === '/api/tools/calc-carbon') {
        requireAuth(req, 'carbon:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, evaluateCarbonFootprint(body));
      }

      if (method === 'POST' && pathname === '/api/tools/calc-recycled') {
        requireAuth(req, 'recycled:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, evaluateRecycledContent(body));
      }

      // Partners
      if (method === 'GET' && pathname === '/api/partners') {
        const actor = requireAuth(req, 'partners:read');
        const partners = (store.getState().partners || []).filter((p) => canAccessRegion(actor, p.regionCode));
        return sendJson(res, 200, { partners });
      }

      if (method === 'POST' && pathname === '/api/partners') {
        const actor = requireAuth(req, 'partners:write');
        const body = await readJsonBody(req);
        requireRegion(actor, body.regionCode || 'DACH');
        const partner = store.mutate((st) => registerPartner(st, actor, body));
        return sendJson(res, 201, partner);
      }

      // Batteries
      if (method === 'GET' && pathname === '/api/batteries') {
        const actor = requireAuth(req, 'batteries:read');
        const year = url.searchParams.get('year') ? Number(url.searchParams.get('year')) : null;
        const state = store.getState();
        const batteries = (state.batteries || [])
          .filter((b) => (!year || b.reportingYear === year) && canAccessRegion(actor, b.regionCode))
          .map((b) => ({ ...b, gate: evaluateMarketGate(state, b) }));
        return sendJson(res, 200, { batteries });
      }

      if (method === 'POST' && pathname === '/api/batteries') {
        const actor = requireAuth(req, 'batteries:write');
        const body = await readJsonBody(req);
        requireRegion(actor, body.regionCode || 'DACH');
        const battery = store.mutate((st) => registerBattery(st, actor, body));
        await emitDomainEvent('battery.registered', { batteryId: battery.id, ubi: battery.ubi, category: battery.category });
        return sendJson(res, 201, battery);
      }

      // BMS Telemetry Update
      const bmsMatch = pathname.match(/^\/api\/batteries\/([^/]+)\/bms$/);
      if (method === 'POST' && bmsMatch) {
        const actor = requireAuth(req, 'bms:write');
        const id = decodeURIComponent(bmsMatch[1]);
        const bat = (store.getState().batteries || []).find((b) => b.id === id || b.ubi === id);
        if (!bat) return sendJson(res, 404, { error: 'Battery not found', code: 'BATTERY_NOT_FOUND' });
        requireRegion(actor, bat.regionCode);
        const body = await readJsonBody(req);
        const telemetry = store.mutate((st) => recordBmsTelemetry(st, actor, bat.id, body));
        await emitDomainEvent('bms.telemetry_updated', { batteryId: bat.id, ubi: bat.ubi, sohBps: telemetry.sohBps, status: telemetry.status });
        return sendJson(res, 200, telemetry);
      }

      // Annex XIII Tier-3 (NOTIFIED_BODY) Internal View
      const tier3Match = pathname.match(/^\/api\/batteries\/([^/]+)\/dossier$/);
      if (method === 'GET' && tier3Match) {
        const actor = requireAuth(req, 'batteries:read');
        const id = decodeURIComponent(tier3Match[1]);
        const state = store.getState();
        const bat = (state.batteries || []).find((b) => b.id === id || b.ubi === id);
        if (!bat) return sendJson(res, 404, { error: 'Battery not found', code: 'BATTERY_NOT_FOUND' });
        requireRegion(actor, bat.regionCode);
        return sendJson(res, 200, projectPassportForTier(state, bat.ubi, 'NOTIFIED_BODY'));
      }

      // Carbon Footprint Declarations (Art. 7)
      if (method === 'GET' && pathname === '/api/carbon') {
        const actor = requireAuth(req, 'carbon:read');
        const declarations = (store.getState().carbonDeclarations || []).filter((d) => canAccessRegion(actor, d.regionCode));
        return sendJson(res, 200, { declarations });
      }

      if (method === 'POST' && pathname === '/api/carbon') {
        const actor = requireAuth(req, 'carbon:write');
        const body = await readJsonBody(req);
        const bat = (store.getState().batteries || []).find((b) => b.id === body.batteryId || b.ubi === body.batteryId);
        if (!bat) return sendJson(res, 404, { error: 'Battery not found', code: 'BATTERY_NOT_FOUND' });
        requireRegion(actor, bat.regionCode);
        const decl = store.mutate((st) => submitCarbonDeclaration(st, actor, body));
        await emitDomainEvent('carbon.declaration_submitted', { declarationId: decl.id, batteryId: decl.batteryId, performanceClass: decl.performanceClass });
        return sendJson(res, 201, decl);
      }

      const certCarbonMatch = pathname.match(/^\/api\/carbon\/([^/]+)\/certify$/);
      if (method === 'POST' && certCarbonMatch) {
        const actor = requireAuth(req, 'carbon:certify');
        const declId = decodeURIComponent(certCarbonMatch[1]);
        const existing = (store.getState().carbonDeclarations || []).find((d) => d.id === declId);
        if (!existing) return sendJson(res, 404, { error: 'Carbon declaration not found', code: 'CARBON_DECL_NOT_FOUND' });
        requireRegion(actor, existing.regionCode);
        const certified = store.mutate((st) => certifyCarbonDeclaration(st, actor, declId));
        await emitDomainEvent('carbon.declaration_certified', { declarationId: certified.id, batteryId: certified.batteryId });
        return sendJson(res, 200, certified);
      }

      // Recycled Content Declarations (Art. 8)
      if (method === 'GET' && pathname === '/api/recycled') {
        const actor = requireAuth(req, 'recycled:read');
        const declarations = (store.getState().recycledDeclarations || []).filter((d) => canAccessRegion(actor, d.regionCode));
        return sendJson(res, 200, { declarations });
      }

      if (method === 'POST' && pathname === '/api/recycled') {
        const actor = requireAuth(req, 'recycled:write');
        const body = await readJsonBody(req);
        const bat = (store.getState().batteries || []).find((b) => b.id === body.batteryId || b.ubi === body.batteryId);
        if (!bat) return sendJson(res, 404, { error: 'Battery not found', code: 'BATTERY_NOT_FOUND' });
        requireRegion(actor, bat.regionCode);
        const decl = store.mutate((st) => submitRecycledDeclaration(st, actor, body));
        await emitDomainEvent('recycled.declaration_submitted', { declarationId: decl.id, batteryId: decl.batteryId, compliant: decl.compliant });
        return sendJson(res, 201, decl);
      }

      const certRecycledMatch = pathname.match(/^\/api\/recycled\/([^/]+)\/certify$/);
      if (method === 'POST' && certRecycledMatch) {
        const actor = requireAuth(req, 'recycled:certify');
        const declId = decodeURIComponent(certRecycledMatch[1]);
        const existing = (store.getState().recycledDeclarations || []).find((d) => d.id === declId);
        if (!existing) return sendJson(res, 404, { error: 'Recycled declaration not found', code: 'RECYCLED_DECL_NOT_FOUND' });
        requireRegion(actor, existing.regionCode);
        const certified = store.mutate((st) => certifyRecycledDeclaration(st, actor, declId));
        await emitDomainEvent('recycled.declaration_certified', { declarationId: certified.id, batteryId: certified.batteryId });
        return sendJson(res, 200, certified);
      }

      // Recycling Efficiency Reports (Art. 71)
      if (method === 'GET' && pathname === '/api/recycling') {
        const actor = requireAuth(req, 'recycling:read');
        const reports = (store.getState().recyclingReports || []).filter((r) => canAccessRegion(actor, r.regionCode));
        return sendJson(res, 200, { reports });
      }

      if (method === 'POST' && pathname === '/api/recycling') {
        const actor = requireAuth(req, 'recycling:write');
        const body = await readJsonBody(req);
        requireRegion(actor, body.regionCode || 'BENELUX');
        const report = store.mutate((st) => submitRecyclingReport(st, actor, body));
        await emitDomainEvent('recycling.report_submitted', { reportId: report.id, compliant: report.compliant });
        return sendJson(res, 201, report);
      }

      // Digital Battery Passports (Art. 77)
      if (method === 'GET' && pathname === '/api/passports') {
        const actor = requireAuth(req, 'passports:read');
        const passports = (store.getState().passports || []).filter((p) => canAccessRegion(actor, p.regionCode));
        return sendJson(res, 200, { passports });
      }

      if (method === 'POST' && pathname === '/api/passports') {
        const actor = requireAuth(req, 'passports:write');
        const body = await readJsonBody(req);
        const bat = (store.getState().batteries || []).find((b) => b.id === body.batteryId || b.ubi === body.batteryId);
        if (!bat) return sendJson(res, 404, { error: 'Battery not found', code: 'BATTERY_NOT_FOUND' });
        requireRegion(actor, bat.regionCode);
        const passport = store.mutate((st) => compileDigitalPassport(st, actor, body));
        await emitDomainEvent('passport.compiled', { passportId: passport.id, ubi: passport.ubi });
        return sendJson(res, 201, passport);
      }

      const certPassportMatch = pathname.match(/^\/api\/passports\/([^/]+)\/certify$/);
      if (method === 'POST' && certPassportMatch) {
        const actor = requireAuth(req, 'passports:certify');
        const passportId = decodeURIComponent(certPassportMatch[1]);
        const existing = (store.getState().passports || []).find((p) => p.id === passportId || p.ubi === passportId);
        if (!existing) return sendJson(res, 404, { error: 'Passport not found', code: 'PASSPORT_NOT_FOUND' });
        requireRegion(actor, existing.regionCode);
        const certified = store.mutate((st) => certifyDigitalPassport(st, actor, existing.id));
        await emitDomainEvent('passport.certified', { passportId: certified.id, ubi: certified.ubi });
        return sendJson(res, 200, certified);
      }

      // EU Market Release Gate
      if (method === 'GET' && pathname === '/api/gate/market') {
        const actor = requireAuth(req, 'batteries:read');
        const ubi = url.searchParams.get('ubi') || url.searchParams.get('batteryId');
        if (!ubi) return sendJson(res, 400, { error: 'Missing ubi or batteryId parameter', code: 'MISSING_UBI' });
        const state = store.getState();
        const bat = state.batteries.find((b) => b.ubi === ubi || b.id === ubi);
        if (!bat) return sendJson(res, 404, { error: 'Battery not found', code: 'BATTERY_NOT_FOUND' });
        requireRegion(actor, bat.regionCode);
        return sendJson(res, 200, evaluateMarketGate(state, bat));
      }

      // Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:read');
        const waivers = (store.getState().waivers || []).filter((w) => canAccessRegion(actor, w.regionCode));
        return sendJson(res, 200, { waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:write');
        const body = await readJsonBody(req);
        const bat = (store.getState().batteries || []).find((b) => b.id === body.batteryId || b.ubi === body.batteryId);
        if (!bat) return sendJson(res, 404, { error: 'Battery not found', code: 'BATTERY_NOT_FOUND' });
        requireRegion(actor, bat.regionCode);
        const waiver = store.mutate((st) => requestWaiver(st, actor, body));
        return sendJson(res, 201, waiver);
      }

      const approveWaiverMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && approveWaiverMatch) {
        const actor = requireAuth(req, 'waivers:approve');
        const wid = decodeURIComponent(approveWaiverMatch[1]);
        const existing = (store.getState().waivers || []).find((w) => w.id === wid);
        if (!existing) return sendJson(res, 404, { error: 'Waiver not found', code: 'WAIVER_NOT_FOUND' });
        requireRegion(actor, existing.regionCode);
        const approved = store.mutate((st) => approveWaiver(st, actor, wid));
        await emitDomainEvent('waiver.approved', { waiverId: approved.id, batteryId: approved.batteryId });
        return sendJson(res, 200, approved);
      }

      const revokeWaiverMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokeWaiverMatch) {
        const actor = requireAuth(req, 'waivers:approve');
        const wid = decodeURIComponent(revokeWaiverMatch[1]);
        const existing = (store.getState().waivers || []).find((w) => w.id === wid);
        if (!existing) return sendJson(res, 404, { error: 'Waiver not found', code: 'WAIVER_NOT_FOUND' });
        requireRegion(actor, existing.regionCode);
        const body = await readJsonBody(req);
        const revoked = store.mutate((st) => revokeWaiver(st, actor, wid, body.reason));
        return sendJson(res, 200, revoked);
      }

      // Governance Freeze & Posture Radar
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, 'governance:freeze');
        const body = await readJsonBody(req);
        const rec = store.mutate((st) => setRegionFreeze(st, actor, body.regionCode || 'GLOBAL', body.frozen !== false, body.reason));
        await emitDomainEvent('governance.freeze_updated', rec);
        return sendJson(res, 200, rec);
      }

      if (method === 'POST' && pathname === '/api/radar/sweep') {
        const actor = requireAuth(req, 'radar:run');
        const body = await readJsonBody(req);
        const sweep = store.mutate((st) => runPostureRadar(st, actor, body));
        await emitDomainEvent('radar.sweep_executed', { sweepId: sweep.id, passedCount: sweep.passedCount, blockedCount: sweep.blockedCount });
        return sendJson(res, 201, sweep);
      }

      // Certificates & JWKS Rotation
      if (method === 'POST' && pathname === '/api/certificates/verify') {
        requireAuth(req, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, verifyCertificateWithJwks(body.token, getJwks(store.getState()), body.prefix || null));
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, 'keys:rotate');
        const jwks = store.mutate((st) => rotateSigningKeys(st, actor));
        return sendJson(res, 200, jwks);
      }

      // 10-Year AES-256-GCM AAD Technical Dossier Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:read');
        const vault = ensureVaultState(store.getState());
        const docs = vault.documents.filter((d) => canAccessRegion(actor, d.regionCode)).map(sanitizeVaultMeta);
        return sendJson(res, 200, { activeKekId: vault.activeKekId, totalKeks: vault.keks.length, documents: docs });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:write');
        const body = await readJsonBody(req);
        if (body.regionCode) requireRegion(actor, body.regionCode);
        const doc = store.mutate((st) => storeVaultDocument(st, actor, body));
        return sendJson(res, 201, doc);
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, 'vault:rotate');
        const rotated = store.mutate((st) => rotateVaultKek(st, actor));
        return sendJson(res, 200, rotated);
      }

      const decryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'POST' && decryptMatch) {
        const actor = requireAuth(req, 'vault:decrypt');
        const docId = decodeURIComponent(decryptMatch[1]);
        const existing = ensureVaultState(store.getState()).documents.find((d) => d.id === docId);
        if (!existing) return sendJson(res, 404, { error: 'Vault document not found', code: 'VAULT_DOC_NOT_FOUND' });
        requireRegion(actor, existing.regionCode);
        const result = store.mutate((st) => decryptVaultDocument(st, actor, docId));
        return sendJson(res, 200, result);
      }

      const holdMatch = pathname.match(/^\/api\/vault\/([^/]+)\/hold$/);
      if (method === 'POST' && holdMatch) {
        const actor = requireAuth(req, 'vault:hold');
        const docId = decodeURIComponent(holdMatch[1]);
        const existing = ensureVaultState(store.getState()).documents.find((d) => d.id === docId);
        if (!existing) return sendJson(res, 404, { error: 'Vault document not found', code: 'VAULT_DOC_NOT_FOUND' });
        requireRegion(actor, existing.regionCode);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => setLegalHold(st, actor, docId, body.enabled !== false, body.reason));
        return sendJson(res, 200, updated);
      }

      const shredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && shredMatch) {
        const actor = requireAuth(req, 'vault:shred');
        const docId = decodeURIComponent(shredMatch[1]);
        const existing = ensureVaultState(store.getState()).documents.find((d) => d.id === docId);
        if (!existing) return sendJson(res, 404, { error: 'Vault document not found', code: 'VAULT_DOC_NOT_FOUND' });
        requireRegion(actor, existing.regionCode);
        const shredded = store.mutate((st) => shredVaultDocument(st, actor, docId));
        return sendJson(res, 200, shredded);
      }

      // Portal Admin Management (Never exposes pinHash)
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const invites = (store.getState().portalInvites || [])
          .filter((i) => canAccessRegion(actor, i.regionCode))
          .map(({ pinHash, ...safe }) => safe);
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        const state = store.getState();
        const partner = (state.partners || []).find((p) => p.id === body.partnerId);
        if (!partner) return sendJson(res, 404, { error: 'Partner not found', code: 'PARTNER_NOT_FOUND' });
        requireRegion(actor, partner.regionCode);
        const pin = String(body.pin || '').trim();
        if (pin.length < 6) return sendJson(res, 400, { error: 'PIN must be at least 6 characters', code: 'WEAK_PIN' });
        const inv = {
          id: body.id || randomId('inv'),
          partnerId: partner.id,
          partnerName: partner.name,
          partnerType: partner.partnerType,
          regionCode: partner.regionCode,
          contactEmail: body.contactEmail || partner.contactEmail,
          pinHash: hashPin(pin),
          active: true,
          createdBy: actorLabel(actor),
          createdAt: new Date().toISOString(),
        };
        store.mutate((st) => {
          st.portalInvites.push(inv);
          appendAudit(st, {
            action: 'portal.invite_created',
            actor,
            regionCode: partner.regionCode,
            targetId: inv.id,
            details: { partnerId: partner.id, partnerType: partner.partnerType },
          });
        });
        const { pinHash, ...safe } = inv;
        return sendJson(res, 201, safe);
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        if (!body.jti) return sendJson(res, 400, { error: 'jti is required', code: 'MISSING_JTI' });
        store.mutate((st) => {
          if (!st.security.revokedPortalJtis.includes(body.jti)) {
            st.security.revokedPortalJtis.push(body.jti);
          }
          appendAudit(st, {
            action: 'portal.token_revoked',
            actor,
            targetId: body.jti,
            details: { reason: body.reason || 'Revoked by administrator' },
          });
        });
        return sendJson(res, 200, { revoked: true, jti: body.jti });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, 'webhooks:read');
        const state = store.getState();
        return sendJson(res, 200, {
          webhooks: state.webhooks || [],
          deliveries: (state.webhookDeliveries || []).slice(-50),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, 'webhooks:write');
        const body = await readJsonBody(req);
        const wh = store.mutate((st) => createWebhookEndpoint(st, actor, body, { allowLocalhost: allowLocalhostWebhooks }));
        return sendJson(res, 201, wh);
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, 'webhooks:write');
        const wh = store.mutate((st) => rotateWebhookSecret(st, actor, decodeURIComponent(whRotateMatch[1])));
        return sendJson(res, 200, wh);
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(req, 'webhooks:write');
        const replayed = await replayDelivery(store.getState(), actor, decodeURIComponent(whReplayMatch[1]), {
          allowLocalhost: allowLocalhostWebhooks,
        });
        store.save();
        return sendJson(res, 200, replayed);
      }

      // Exports (BOM CSV, DIN SPEC 99100 JSON-LD, Printable A4 EU DoC HTML)
      if (method === 'GET' && pathname === '/api/exports/passports.csv') {
        const actor = requireAuth(req, 'exports:read');
        return sendText(res, 200, 'text/csv; charset=utf-8', exportPassportsCsv(store.getState(), actor), {
          'Content-Disposition': 'attachment; filename="batteryforge-passports.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/carbon.csv') {
        const actor = requireAuth(req, 'exports:read');
        return sendText(res, 200, 'text/csv; charset=utf-8', exportCarbonCsv(store.getState(), actor), {
          'Content-Disposition': 'attachment; filename="batteryforge-carbon.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/recycled.csv') {
        const actor = requireAuth(req, 'exports:read');
        return sendText(res, 200, 'text/csv; charset=utf-8', exportRecycledCsv(store.getState(), actor), {
          'Content-Disposition': 'attachment; filename="batteryforge-recycled.csv"',
        });
      }

      const jsonLdMatch = pathname.match(/^\/api\/exports\/passport\/([^/]+)\.jsonld$/);
      if (method === 'GET' && jsonLdMatch) {
        const actor = requireAuth(req, 'exports:read');
        const id = decodeURIComponent(jsonLdMatch[1]);
        const state = store.getState();
        const bat = (state.batteries || []).find((b) => b.id === id || b.ubi === id);
        if (!bat) return sendJson(res, 404, { error: 'Battery not found', code: 'BATTERY_NOT_FOUND' });
        requireRegion(actor, bat.regionCode);
        return sendJson(res, 200, exportDinSpec99100JsonLd(state, bat.id), {
          'Content-Type': 'application/ld+json; charset=utf-8',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/eu-doc.html') {
        const actor = requireAuth(req, 'exports:read');
        const year = Number(url.searchParams.get('year') || 2026);
        return sendText(res, 200, 'text/html; charset=utf-8', exportEuDocHtml(store.getState(), actor, year));
      }

      // Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, 'audit:read');
        const state = store.getState();
        const visible = (state.auditLog || []).filter((e) => !e.regionCode || canAccessRegion(actor, e.regionCode));
        return sendJson(res, 200, {
          verification: verifyAuditChain(state.auditLog),
          entries: visible.slice(-100),
        });
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
      });
    }
  });

  return {
    server,
    store,
    sseHub,
    close() {
      sseHub.closeAll();
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3091);
  const host = process.env.HOST || '127.0.0.1';
  const app = createApp();
  app.server.listen(port, host, () => {
    console.log(`BatteryForge (EU 2023/1542 Digital Battery Passport Studio) listening on http://${host}:${port}`);
  });
}

module.exports = { createApp };
