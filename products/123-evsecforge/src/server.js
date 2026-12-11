'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const {
  assertNoPrototypePollution,
  randomId,
  hashSecretPin,
  verifySecretPin,
  rotateSigningKey,
  getJwksDocument,
  signCertificate,
  verifyCertificateWithJwks,
  signPortalToken,
  verifyPortalToken,
  verifyActorEsigReauth,
  appendAudit,
  verifyAuditChain,
  authenticateActor,
  hasPermission,
  canAccessEvRegion,
} = require('./security');
const {
  EV_DOMAINS,
  EV_REGIONS,
  CHARGER_TIERS,
  MANDATORY_CONTROLS,
  NON_WAIVABLE_CODES,
  validateEvseId,
  validateEmaid,
  validateStationRegistryId,
  evaluateEvseAssetCompliance,
  evaluateEvAuditCompliance,
  evaluateFirmwareOrPkiCompliance,
  evaluateEvIncidentDeadlines,
} = require('./evsec-engine');
const { evaluateStationGate, computePortfolioSummary } = require('./compliance-engine');
const {
  storeVaultDocument,
  sanitizeVaultMeta,
  decryptVaultDocument,
  rotateVaultKek,
  setVaultLegalHold,
  shredVaultDocument,
} = require('./vault-engine');
const {
  createWebhook,
  rotateWebhookSecret,
  emitWebhookEvent,
  replayDelivery,
} = require('./webhook-engine');
const {
  exportStationsCsv,
  exportEvseAssetsCsv,
  exportFirmwarePkiCsv,
  exportIncidentsCsv,
  buildRegulatoryDossierJson,
  exportDossierHtml,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const RADAR_COOLDOWN_MS = 24 * 60 * 60 * 1000;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function setSecurityHeaders(res) {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
}

function sendJson(res, status, data) {
  setSecurityHeaders(res);
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function sendBuffer(res, status, contentType, buf, extraHeaders = {}) {
  setSecurityHeaders(res);
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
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

function createError(status, code, message, extra = {}) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  Object.assign(err, extra);
  return err;
}

function createEvSecServer(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'evsecforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();
  const metrics = {
    requestsTotal: 0,
    errorsTotal: 0,
    gateChecksTotal: 0,
    certificatesIssued: 0,
    startedAt: Date.now(),
  };

  function getApiKeyFromReq(req, urlObj) {
    const h = req.headers['x-api-key'];
    if (h) return String(h);
    const auth = req.headers.authorization;
    if (auth && auth.startsWith('Bearer ')) return auth.slice(7).trim();
    const q = urlObj.searchParams.get('apiKey');
    if (q) return q;
    return null;
  }

  function requireAuth(req, urlObj, permission) {
    const key = getApiKeyFromReq(req, urlObj);
    const actor = authenticateActor(store.getState(), key);
    if (!actor) throw createError(401, 'UNAUTHORIZED', 'Valid EVSecForge API key required');
    if (permission && !hasPermission(actor, permission)) {
      throw createError(403, 'FORBIDDEN_ROLE', `Role ${actor.role} lacks permission "${permission}"`);
    }
    return actor;
  }

  function enforceRegionAccess(actor, evRegion) {
    if (!canAccessEvRegion(actor, evRegion)) {
      throw createError(
        403,
        'REGION_SCOPE_FORBIDDEN',
        `Actor region scope "${actor.regionScope}" cannot access "${evRegion}"`
      );
    }
  }

  function enforceDualControlSoD(actor, createdBy, resourceLabel) {
    if (createdBy && actor.id === createdBy) {
      throw createError(
        409,
        'SOD_SELF_APPROVAL_BLOCKED',
        `Dual-control Separation of Duties violation: creator "${createdBy}" cannot approve/certify own ${resourceLabel}`
      );
    }
  }

  function emitLive(eventName, payload, evRegion = 'ALL') {
    sseHub.broadcast(eventName, payload, evRegion);
    emitWebhookEvent(store.getState(), eventName, payload, {
      allowLoopback: allowLoopbackWebhooks,
    }).catch(() => {});
  }

  function serveStatic(req, res, rawPathname) {
    const rawTarget = String(req.url || '/').split('?')[0];
    if (
      rawTarget.includes('..') ||
      /%2e%2e/i.test(rawTarget) ||
      /%2f/i.test(rawTarget) ||
      /%5c/i.test(rawTarget) ||
      rawTarget.includes('\\')
    ) {
      return sendJson(res, 403, { error: 'FORBIDDEN_PATH', message: 'Path traversal rejected' });
    }
    const relPath =
      rawPathname === '/' ? 'index.html' : rawPathname === '/portal' ? 'portal.html' : rawPathname.replace(/^\/+/, '');
    const fullPath = path.resolve(PUBLIC_DIR, relPath);
    const publicRoot = path.resolve(PUBLIC_DIR);
    if (!fullPath.startsWith(publicRoot + path.sep) && fullPath !== publicRoot) {
      return sendJson(res, 403, { error: 'FORBIDDEN_PATH', message: 'Path traversal rejected' });
    }
    if (!fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
      return sendJson(res, 404, { error: 'NOT_FOUND', message: 'Static asset not found' });
    }
    const ext = path.extname(fullPath).toLowerCase();
    const mime = MIME_TYPES[ext] || 'application/octet-stream';
    const buf = fs.readFileSync(fullPath);
    return sendBuffer(res, 200, mime, buf);
  }

  async function handleRequest(req, res) {
    metrics.requestsTotal += 1;
    const rawUrl = req.url || '/';
    const rawPathOnly = rawUrl.split('?')[0];
    if (
      rawPathOnly.includes('..') ||
      /%2e%2e/i.test(rawPathOnly) ||
      rawPathOnly.includes('\\') ||
      /%5c/i.test(rawPathOnly)
    ) {
      return sendJson(res, 403, { error: 'FORBIDDEN_PATH', message: 'Path traversal rejected' });
    }

    const urlObj = new URL(rawUrl, 'http://localhost');
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // Public endpoints
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          ok: true,
          product: 'EVSecForge',
          version: '1.0.0',
          uptimeSec: Math.floor((Date.now() - metrics.startedAt) / 1000),
          auditChainValid: verifyAuditChain(store.getState().auditLog).valid,
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwksDocument(store.getState()));
      }

      if (method === 'GET' && pathname === '/metrics') {
        const summary = computePortfolioSummary(store.getState(), 'ALL');
        const lines = [
          '# HELP evsecforge_requests_total Total HTTP requests',
          '# TYPE evsecforge_requests_total counter',
          `evsecforge_requests_total ${metrics.requestsTotal}`,
          '# HELP evsecforge_gate_checks_total Total charging station gate checks',
          '# TYPE evsecforge_gate_checks_total counter',
          `evsecforge_gate_checks_total ${metrics.gateChecksTotal}`,
          '# HELP evsecforge_stations_total Total registered charging stations',
          '# TYPE evsecforge_stations_total gauge',
          `evsecforge_stations_total ${summary.totalStations}`,
          '# HELP evsecforge_stations_passed Total passing stations',
          '# TYPE evsecforge_stations_passed gauge',
          `evsecforge_stations_passed ${summary.passedStations}`,
          '# HELP evsecforge_open_blockers Total open compliance blockers',
          '# TYPE evsecforge_open_blockers gauge',
          `evsecforge_open_blockers ${summary.totalBlockers}`,
          '# HELP evsecforge_global_freeze Global V2G/charging grid freeze status',
          '# TYPE evsecforge_global_freeze gauge',
          `evsecforge_global_freeze ${summary.globalFreeze ? 1 : 0}`,
        ];
        return sendBuffer(res, 200, 'text/plain; version=0.0.4; charset=utf-8', Buffer.from(`${lines.join('\n')}\n`, 'utf8'));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const summary = computePortfolioSummary(store.getState(), 'ALL');
        return sendJson(res, 200, {
          product: 'EVSecForge',
          standard: 'ISO 15118-20 Plug&Charge · OCPP 2.0.1 Profile 3 · US NEVI / EU AFIR',
          globalFreeze: summary.globalFreeze,
          totalStations: summary.totalStations,
          passedStations: summary.passedStations,
          blockedStations: summary.blockedStations,
          totalBlockers: summary.totalBlockers,
          status: summary.globalFreeze ? 'FROZEN' : summary.blockedStations === 0 ? 'COMPLIANT' : 'ATTENTION_REQUIRED',
          generatedAt: summary.generatedAt,
        });
      }

      if (method === 'GET' && !pathname.startsWith('/api/')) {
        return serveStatic(req, res, pathname);
      }

      if (method === 'POST' && pathname === '/api/validate/identifiers') {
        requireAuth(req, urlObj, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, {
          evseId: body.evseId !== undefined ? validateEvseId(body.evseId) : null,
          emaid: body.emaid !== undefined ? validateEmaid(body.emaid) : null,
          stationRegistryId:
            body.stationRegistryId !== undefined ? validateStationRegistryId(body.stationRegistryId) : null,
        });
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        requireAuth(req, urlObj, 'overview:read');
        const body = await readJsonBody(req);
        const result = verifyCertificateWithJwks(body.token, body.expectedPrefix, getJwksDocument(store.getState()));
        return sendJson(res, result.valid ? 200 : 422, result);
      }

      if (method === 'GET' && pathname === '/api/auth/me') {
        const actor = requireAuth(req, urlObj, 'overview:read');
        return sendJson(res, 200, {
          id: actor.id,
          name: actor.name,
          role: actor.role,
          regionScope: actor.regionScope,
        });
      }

      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, urlObj, 'overview:read');
        const summary = computePortfolioSummary(store.getState(), actor.regionScope);
        return sendJson(res, 200, {
          ...summary,
          actor: { id: actor.id, name: actor.name, role: actor.role, regionScope: actor.regionScope },
          constants: { EV_DOMAINS, EV_REGIONS, CHARGER_TIERS },
          auditChain: verifyAuditChain(store.getState().auditLog),
        });
      }

      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, urlObj, 'overview:read');
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, actor);
        return;
      }

      // --- CHARGING STATIONS ---
      if (method === 'GET' && pathname === '/api/stations') {
        const actor = requireAuth(req, urlObj, 'stations:read');
        const list = store
          .getState()
          .stations.filter((s) => canAccessEvRegion(actor, s.evRegion))
          .map((s) => ({ ...s, gate: evaluateStationGate(store.getState(), s.id) }));
        return sendJson(res, 200, { stations: list });
      }

      if (method === 'POST' && pathname === '/api/stations') {
        const actor = requireAuth(req, urlObj, 'stations:write');
        const body = await readJsonBody(req);
        const regCheck = validateStationRegistryId(body.stationRegistryId);
        if (!regCheck.valid) throw createError(400, 'INVALID_STATION_REGISTRY_ID', regCheck.reason);
        const evRegion = String(body.evRegion || 'US_NEVI_23CFR680').toUpperCase();
        if (!EV_REGIONS.includes(evRegion)) throw createError(400, 'INVALID_EV_REGION', `Unsupported evRegion "${evRegion}"`);
        enforceRegionAccess(actor, evRegion);
        const evDomain = String(body.evDomain || 'HIGHWAY_DCFC_CORRIDOR').toUpperCase();
        if (!EV_DOMAINS.includes(evDomain)) throw createError(400, 'INVALID_EV_DOMAIN', `Unsupported evDomain "${evDomain}"`);
        const chargerTier = String(body.chargerTier || 'DCFC_350KW').toUpperCase();
        if (!CHARGER_TIERS.includes(chargerTier)) throw createError(400, 'INVALID_CHARGER_TIER', `Unsupported chargerTier "${chargerTier}"`);

        const station = store.mutate((state) => {
          const now = new Date().toISOString();
          const rec = {
            id: randomId('st'),
            name: String(body.name || 'Unnamed EV Fast-Charging Station').trim(),
            stationRegistryId: regCheck.value,
            evRegion,
            evDomain,
            chargerTier,
            cpoOperatorId: String(body.cpoOperatorId || 'US*EVC').toUpperCase(),
            dailyChargingRevenueCents: String(body.dailyChargingRevenueCents || '1850000'),
            estimatedOutageDays: Math.max(1, Number(body.estimatedOutageDays || 4)),
            neviGrantAtRiskCents: String(body.neviGrantAtRiskCents || '25000000'),
            annualRevenueCents: String(body.annualRevenueCents || '60000000000'),
            status: 'DRAFT',
            createdBy: actor.id,
            certifiedBy: null,
            certifiedAt: null,
            certificate: null,
            createdAt: now,
          };
          state.stations.push(rec);
          for (const def of MANDATORY_CONTROLS) {
            state.controls.push({
              id: `ctrl_${rec.id}_${def.code}`,
              stationId: rec.id,
              evRegion,
              code: def.code,
              pillar: def.pillar,
              title: def.title,
              clause: def.clause,
              nonWaivable: def.nonWaivable,
              status: body.initializeControlsImplemented ? 'IMPLEMENTED' : 'NOT_STARTED',
              evidenceNote: body.initializeControlsImplemented ? 'Initialized baseline' : '',
              updatedBy: actor.id,
              updatedAt: now,
            });
          }
          appendAudit(state, {
            action: 'STATION_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: evRegion,
            resourceType: 'station',
            resourceId: rec.id,
            summary: `Registered EV station ${rec.name} (${rec.stationRegistryId})`,
          });
          return rec;
        });

        emitLive('station.registered', { stationId: station.id, registryId: station.stationRegistryId }, station.evRegion);
        return sendJson(res, 201, { station, gate: evaluateStationGate(store.getState(), station.id) });
      }

      const stCertMatch = pathname.match(/^\/api\/stations\/([^/]+)\/certify$/);
      if (method === 'POST' && stCertMatch) {
        const actor = requireAuth(req, urlObj, 'stations:certify');
        const body = await readJsonBody(req);
        const stId = stCertMatch[1];
        const existing = store.getState().stations.find((s) => s.id === stId);
        if (!existing) throw createError(404, 'STATION_NOT_FOUND', `Station "${stId}" not found`);
        enforceRegionAccess(actor, existing.evRegion);
        enforceDualControlSoD(actor, existing.createdBy, 'station certification');
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'EV_STATION_AFIR_NEVI_CERTIFIED', [
          'EV_STATION_AFIR_NEVI_CERTIFIED',
        ]);

        const updated = store.mutate((state) => {
          const target = state.stations.find((s) => s.id === stId);
          const now = new Date().toISOString();
          target.status = 'CERTIFIED';
          target.certifiedBy = actor.id;
          target.certifiedAt = now;
          target.esig = esig;
          target.certificate = signCertificate(state, 'EVST1', {
            stationId: target.id,
            stationRegistryId: target.stationRegistryId,
            evRegion: target.evRegion,
            chargerTier: target.chargerTier,
            certifiedBy: actor.id,
            signatureMeaning: esig.signatureMeaning,
            certifiedAt: now,
          });
          metrics.certificatesIssued += 1;
          appendAudit(state, {
            action: 'STATION_CERTIFIED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.evRegion,
            resourceType: 'station',
            resourceId: target.id,
            summary: `Certified station ${target.name} with EVST1`,
          });
          return target;
        });

        emitLive('station.certified', { stationId: updated.id, kid: updated.certificate.kid }, updated.evRegion);
        return sendJson(res, 200, { station: updated, certificate: updated.certificate });
      }

      const stGateMatch = pathname.match(/^\/api\/stations\/([^/]+)\/gate$/);
      if (method === 'GET' && stGateMatch) {
        const actor = requireAuth(req, urlObj, 'stations:read');
        const stId = stGateMatch[1];
        const st = store.getState().stations.find((s) => s.id === stId);
        if (!st) throw createError(404, 'STATION_NOT_FOUND', `Station "${stId}" not found`);
        enforceRegionAccess(actor, st.evRegion);
        metrics.gateChecksTotal += 1;
        const gate = evaluateStationGate(store.getState(), stId);
        return sendJson(res, gate.httpStatus, gate);
      }

      // --- CONTROLS ---
      if (method === 'GET' && pathname === '/api/controls') {
        const actor = requireAuth(req, urlObj, 'controls:read');
        const stFilter = urlObj.searchParams.get('stationId');
        const list = store
          .getState()
          .controls.filter(
            (c) => canAccessEvRegion(actor, c.evRegion) && (!stFilter || c.stationId === stFilter)
          );
        return sendJson(res, 200, { controls: list });
      }

      const ctrlUpdateMatch = pathname.match(/^\/api\/controls\/([^/]+)$/);
      if (method === 'PATCH' && ctrlUpdateMatch) {
        const actor = requireAuth(req, urlObj, 'controls:write');
        const body = await readJsonBody(req);
        const ctrlId = ctrlUpdateMatch[1];
        const existing = store.getState().controls.find((c) => c.id === ctrlId);
        if (!existing) throw createError(404, 'CONTROL_NOT_FOUND', `Control "${ctrlId}" not found`);
        enforceRegionAccess(actor, existing.evRegion);
        const validStatuses = ['NOT_STARTED', 'IN_PROGRESS', 'IMPLEMENTED', 'FAILED'];
        const nextStatus = String(body.status || existing.status).toUpperCase();
        if (!validStatuses.includes(nextStatus)) {
          throw createError(400, 'INVALID_CONTROL_STATUS', `Status must be one of ${validStatuses.join(', ')}`);
        }

        const updated = store.mutate((state) => {
          const target = state.controls.find((c) => c.id === ctrlId);
          target.status = nextStatus;
          if (body.evidenceNote !== undefined) target.evidenceNote = String(body.evidenceNote);
          target.updatedBy = actor.id;
          target.updatedAt = new Date().toISOString();
          appendAudit(state, {
            action: 'CONTROL_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.evRegion,
            resourceType: 'control',
            resourceId: target.id,
            summary: `Updated control ${target.code} -> ${target.status}`,
          });
          return target;
        });

        emitLive('control.updated', { controlId: updated.id, code: updated.code, status: updated.status }, updated.evRegion);
        return sendJson(res, 200, { control: updated });
      }

      // --- EVSE CHARGER ASSETS ---
      if (method === 'GET' && pathname === '/api/evse-assets') {
        const actor = requireAuth(req, urlObj, 'evse_assets:read');
        const stFilter = urlObj.searchParams.get('stationId');
        const list = store
          .getState()
          .evseAssets.filter(
            (a) => canAccessEvRegion(actor, a.evRegion) && (!stFilter || a.stationId === stFilter)
          )
          .map((a) => {
            const st = store.getState().stations.find((s) => s.id === a.stationId);
            return { ...a, evaluation: evaluateEvseAssetCompliance(a, st) };
          });
        return sendJson(res, 200, { evseAssets: list });
      }

      if (method === 'POST' && pathname === '/api/evse-assets') {
        const actor = requireAuth(req, urlObj, 'evse_assets:write');
        const body = await readJsonBody(req);
        const st = store.getState().stations.find((s) => s.id === body.stationId);
        if (!st) throw createError(404, 'STATION_NOT_FOUND', `Station "${body.stationId}" not found`);
        enforceRegionAccess(actor, st.evRegion);
        const evseCheck = validateEvseId(body.evseId);
        if (!evseCheck.valid) throw createError(400, 'INVALID_EVSE_ID', evseCheck.reason);

        const asset = store.mutate((state) => {
          const rec = {
            id: randomId('evse'),
            stationId: st.id,
            evRegion: st.evRegion,
            evseId: evseCheck.value,
            name: String(body.name || 'DCFC EVSE Charger Stall').trim(),
            ocppSecurityProfile: Number(body.ocppSecurityProfile ?? 3),
            tlsVersion: String(body.tlsVersion || 'TLSv1.3'),
            iso15118PkiValid: Boolean(body.iso15118PkiValid),
            ocspStaplingEnabled: Boolean(body.ocspStaplingEnabled),
            tpm2HsmEnabled: Boolean(body.tpm2HsmEnabled),
            signedFirmwareBootVerified: Boolean(body.signedFirmwareBootVerified),
            tamperSwitchSealed: Boolean(body.tamperSwitchSealed),
            paymentTerminalAntiSkimVerified: Boolean(body.paymentTerminalAntiSkimVerified),
            uptimeBps: Number(body.uptimeBps ?? 9900),
            unpatchedCriticalCveCount: Math.max(0, Number(body.unpatchedCriticalCveCount || 0)),
            certDaysRemaining: Number(body.certDaysRemaining ?? 180),
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            approvedBy: null,
            approvedAt: null,
            certificate: null,
            createdAt: new Date().toISOString(),
          };
          state.evseAssets.unshift(rec);
          appendAudit(state, {
            action: 'EVSE_ASSET_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: st.evRegion,
            resourceType: 'evse_asset',
            resourceId: rec.id,
            summary: `Registered EVSE ${rec.evseId} (${rec.name})`,
          });
          return rec;
        });

        const evaluation = evaluateEvseAssetCompliance(asset, st);
        emitLive('evse_asset.registered', { assetId: asset.id, evseId: asset.evseId, compliant: evaluation.compliant }, st.evRegion);
        return sendJson(res, 201, { evseAsset: asset, evaluation });
      }

      const evseApproveMatch = pathname.match(/^\/api\/evse-assets\/([^/]+)\/approve$/);
      if (method === 'POST' && evseApproveMatch) {
        const actor = requireAuth(req, urlObj, 'evse_assets:approve');
        const body = await readJsonBody(req);
        const assetId = evseApproveMatch[1];
        const existing = store.getState().evseAssets.find((a) => a.id === assetId);
        if (!existing) throw createError(404, 'EVSE_ASSET_NOT_FOUND', `EVSE asset "${assetId}" not found`);
        const st = store.getState().stations.find((s) => s.id === existing.stationId);
        enforceRegionAccess(actor, existing.evRegion);
        enforceDualControlSoD(actor, existing.createdBy, 'EVSE charger approval');

        // Atomic candidate validation BEFORE mutating state
        const candidate = { ...existing };
        const patchable = [
          'ocppSecurityProfile',
          'tlsVersion',
          'iso15118PkiValid',
          'ocspStaplingEnabled',
          'tpm2HsmEnabled',
          'signedFirmwareBootVerified',
          'tamperSwitchSealed',
          'paymentTerminalAntiSkimVerified',
          'uptimeBps',
          'unpatchedCriticalCveCount',
          'certDaysRemaining',
        ];
        for (const field of patchable) {
          if (body[field] !== undefined) candidate[field] = body[field];
        }
        const evalRes = evaluateEvseAssetCompliance(candidate, st);
        if (!evalRes.compliant) {
          throw createError(409, 'EVSE_ASSET_GATE_FAILED', evalRes.reasons.join('; '), { reasons: evalRes.reasons });
        }

        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'EVSE_OCPP3_PKI_APPROVED', [
          'EVSE_OCPP3_PKI_APPROVED',
        ]);

        const updated = store.mutate((state) => {
          const target = state.evseAssets.find((a) => a.id === assetId);
          for (const field of patchable) {
            if (body[field] !== undefined) target[field] = body[field];
          }
          const now = new Date().toISOString();
          target.status = 'APPROVED';
          target.approvedBy = actor.id;
          target.approvedAt = now;
          target.esig = esig;
          target.certificate = signCertificate(state, 'EVSE1', {
            assetId: target.id,
            stationId: target.stationId,
            evseId: target.evseId,
            ocppSecurityProfile: target.ocppSecurityProfile,
            iso15118PkiValid: target.iso15118PkiValid,
            approvedBy: actor.id,
            signatureMeaning: esig.signatureMeaning,
            approvedAt: now,
          });
          metrics.certificatesIssued += 1;
          appendAudit(state, {
            action: 'EVSE_ASSET_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.evRegion,
            resourceType: 'evse_asset',
            resourceId: target.id,
            summary: `Approved EVSE ${target.evseId} with EVSE1`,
          });
          return target;
        });

        emitLive('evse_asset.approved', { assetId: updated.id, kid: updated.certificate.kid }, updated.evRegion);
        return sendJson(res, 200, { evseAsset: updated, certificate: updated.certificate });
      }

      // --- PENTEST & TAMPER AUDITS ---
      if (method === 'GET' && pathname === '/api/audits') {
        const actor = requireAuth(req, urlObj, 'audits:read');
        const list = store
          .getState()
          .audits.filter((a) => canAccessEvRegion(actor, a.evRegion))
          .map((a) => ({ ...a, evaluation: evaluateEvAuditCompliance(a) }));
        return sendJson(res, 200, { audits: list });
      }

      if (method === 'POST' && pathname === '/api/audits') {
        const actor = requireAuth(req, urlObj, 'audits:write');
        const body = await readJsonBody(req);
        const st = store.getState().stations.find((s) => s.id === body.stationId);
        if (!st) throw createError(404, 'STATION_NOT_FOUND', `Station "${body.stationId}" not found`);
        enforceRegionAccess(actor, st.evRegion);

        const audit = store.mutate((state) => {
          const rec = {
            id: randomId('ev_audit'),
            stationId: st.id,
            evRegion: st.evRegion,
            auditType: String(body.auditType || 'OCPP_PENETRATION_TEST').toUpperCase(),
            title: String(body.title || 'Annual EVSE Pentest & Physical Tamper Audit').trim(),
            conductedWithinDays: Math.max(0, Number(body.conductedWithinDays ?? 0)),
            mtlsDowngradeTestBlocked: Boolean(body.mtlsDowngradeTestBlocked),
            canBusIsolationVerified: Boolean(body.canBusIsolationVerified),
            v2gRampLimiterTested: Boolean(body.v2gRampLimiterTested),
            skimmingInspectionPassed: Boolean(body.skimmingInspectionPassed),
            openCriticalFindings: Math.max(0, Number(body.openCriticalFindings || 0)),
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            approvedBy: null,
            approvedAt: null,
            certificate: null,
            createdAt: new Date().toISOString(),
          };
          state.audits.unshift(rec);
          appendAudit(state, {
            action: 'EV_AUDIT_RECORDED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: st.evRegion,
            resourceType: 'audit',
            resourceId: rec.id,
            summary: `Recorded ${rec.auditType}: ${rec.title}`,
          });
          return rec;
        });
        return sendJson(res, 201, { audit, evaluation: evaluateEvAuditCompliance(audit) });
      }

      const audApproveMatch = pathname.match(/^\/api\/audits\/([^/]+)\/approve$/);
      if (method === 'POST' && audApproveMatch) {
        const actor = requireAuth(req, urlObj, 'audits:approve');
        const body = await readJsonBody(req);
        const auditId = audApproveMatch[1];
        const existing = store.getState().audits.find((a) => a.id === auditId);
        if (!existing) throw createError(404, 'AUDIT_NOT_FOUND', `Audit "${auditId}" not found`);
        enforceRegionAccess(actor, existing.evRegion);
        enforceDualControlSoD(actor, existing.createdBy, 'EVSE audit approval');

        const candidate = { ...existing };
        const patchable = [
          'conductedWithinDays',
          'mtlsDowngradeTestBlocked',
          'canBusIsolationVerified',
          'v2gRampLimiterTested',
          'skimmingInspectionPassed',
          'openCriticalFindings',
        ];
        for (const f of patchable) {
          if (body[f] !== undefined) candidate[f] = body[f];
        }
        const evalRes = evaluateEvAuditCompliance(candidate);
        if (!evalRes.compliant) {
          throw createError(409, 'EV_AUDIT_GATE_FAILED', evalRes.reasons.join('; '), { reasons: evalRes.reasons });
        }

        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'EV_PENTEST_TAMPER_AUDIT_APPROVED', [
          'EV_PENTEST_TAMPER_AUDIT_APPROVED',
        ]);

        const updated = store.mutate((state) => {
          const target = state.audits.find((a) => a.id === auditId);
          for (const f of patchable) {
            if (body[f] !== undefined) target[f] = body[f];
          }
          const now = new Date().toISOString();
          target.status = 'APPROVED';
          target.approvedBy = actor.id;
          target.approvedAt = now;
          target.esig = esig;
          target.certificate = signCertificate(state, 'EVAU1', {
            auditId: target.id,
            stationId: target.stationId,
            auditType: target.auditType,
            approvedBy: actor.id,
            signatureMeaning: esig.signatureMeaning,
            approvedAt: now,
          });
          metrics.certificatesIssued += 1;
          appendAudit(state, {
            action: 'EV_AUDIT_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.evRegion,
            resourceType: 'audit',
            resourceId: target.id,
            summary: `Approved ${target.auditType} with EVAU1`,
          });
          return target;
        });

        emitLive('audit.approved', { auditId: updated.id, kid: updated.certificate.kid }, updated.evRegion);
        return sendJson(res, 200, { audit: updated, certificate: updated.certificate });
      }

      // --- SIGNED FIRMWARE OTA & PKI CERT ROTATIONS ---
      if (method === 'GET' && pathname === '/api/firmware-pki') {
        const actor = requireAuth(req, urlObj, 'firmware_pki:read');
        const list = store
          .getState()
          .firmwarePki.filter((f) => canAccessEvRegion(actor, f.evRegion))
          .map((f) => ({ ...f, evaluation: evaluateFirmwareOrPkiCompliance(f) }));
        return sendJson(res, 200, { firmwarePki: list });
      }

      if (method === 'POST' && pathname === '/api/firmware-pki') {
        const actor = requireAuth(req, urlObj, 'firmware_pki:write');
        const body = await readJsonBody(req);
        const st = store.getState().stations.find((s) => s.id === body.stationId);
        if (!st) throw createError(404, 'STATION_NOT_FOUND', `Station "${body.stationId}" not found`);
        enforceRegionAccess(actor, st.evRegion);

        const rec = store.mutate((state) => {
          const item = {
            id: randomId('ev_fw'),
            stationId: st.id,
            evRegion: st.evRegion,
            recordType: String(body.recordType || 'SIGNED_FIRMWARE_OTA').toUpperCase(),
            title: String(body.title || 'Signed Firmware OTA / PKI Cert Rotation').trim(),
            firmwareVersion: body.firmwareVersion || null,
            signatureVerified: Boolean(body.signatureVerified),
            secureBootCompatible: Boolean(body.secureBootCompatible),
            rollbackImageVerified: Boolean(body.rollbackImageVerified),
            cveSeverity: body.cveSeverity ? String(body.cveSeverity).toUpperCase() : 'CRITICAL',
            patchAgeDays: Number(body.patchAgeDays ?? 0),
            canaryRolloutPct: Number(body.canaryRolloutPct ?? 10),
            offlineAvEngines: Number(body.offlineAvEngines ?? 2),
            keyAlgorithm: body.keyAlgorithm ? String(body.keyAlgorithm).toUpperCase() : 'ECDSA_P384',
            validityDays: Number(body.validityDays ?? 365),
            certChainValidated: Boolean(body.certChainValidated),
            ocspResponderReachable: Boolean(body.ocspResponderReachable),
            dualControlCeremonyWitnessed: Boolean(body.dualControlCeremonyWitnessed),
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            approvedBy: null,
            approvedAt: null,
            certificate: null,
            createdAt: new Date().toISOString(),
          };
          state.firmwarePki.unshift(item);
          appendAudit(state, {
            action: 'FIRMWARE_OR_PKI_RECORDED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: st.evRegion,
            resourceType: 'firmware_pki',
            resourceId: item.id,
            summary: `Recorded ${item.recordType}: ${item.title}`,
          });
          return item;
        });

        return sendJson(res, 201, { record: rec, evaluation: evaluateFirmwareOrPkiCompliance(rec) });
      }

      const fwApproveMatch = pathname.match(/^\/api\/firmware-pki\/([^/]+)\/approve$/);
      if (method === 'POST' && fwApproveMatch) {
        const actor = requireAuth(req, urlObj, 'firmware_pki:approve');
        const body = await readJsonBody(req);
        const recId = fwApproveMatch[1];
        const existing = store.getState().firmwarePki.find((f) => f.id === recId);
        if (!existing) throw createError(404, 'FIRMWARE_PKI_NOT_FOUND', `Record "${recId}" not found`);
        enforceRegionAccess(actor, existing.evRegion);
        enforceDualControlSoD(actor, existing.createdBy, 'firmware OTA / PKI rotation approval');

        const candidate = { ...existing };
        const patchable = [
          'signatureVerified',
          'secureBootCompatible',
          'rollbackImageVerified',
          'patchAgeDays',
          'canaryRolloutPct',
          'offlineAvEngines',
          'keyAlgorithm',
          'validityDays',
          'certChainValidated',
          'ocspResponderReachable',
          'dualControlCeremonyWitnessed',
        ];
        for (const f of patchable) {
          if (body[f] !== undefined) candidate[f] = body[f];
        }
        const evalRes = evaluateFirmwareOrPkiCompliance(candidate);
        if (!evalRes.compliant) {
          throw createError(409, 'FIRMWARE_PKI_GATE_FAILED', evalRes.reasons.join('; '), { reasons: evalRes.reasons });
        }

        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'SIGNED_FIRMWARE_PKI_APPROVED', [
          'SIGNED_FIRMWARE_PKI_APPROVED',
        ]);

        const updated = store.mutate((state) => {
          const target = state.firmwarePki.find((f) => f.id === recId);
          for (const f of patchable) {
            if (body[f] !== undefined) target[f] = body[f];
          }
          const now = new Date().toISOString();
          target.status = 'APPROVED';
          target.approvedBy = actor.id;
          target.approvedAt = now;
          target.esig = esig;
          target.certificate = signCertificate(state, 'EVFW1', {
            recordId: target.id,
            stationId: target.stationId,
            recordType: target.recordType,
            approvedBy: actor.id,
            signatureMeaning: esig.signatureMeaning,
            approvedAt: now,
          });
          metrics.certificatesIssued += 1;
          appendAudit(state, {
            action: 'FIRMWARE_OR_PKI_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.evRegion,
            resourceType: 'firmware_pki',
            resourceId: target.id,
            summary: `Approved ${target.recordType} (${target.id}) with EVFW1`,
          });
          return target;
        });

        emitLive('firmware_pki.approved', { recordId: updated.id, kid: updated.certificate.kid }, updated.evRegion);
        return sendJson(res, 200, { record: updated, certificate: updated.certificate });
      }

      // --- GRID / NIS2 / PAYMENT INCIDENTS ---
      if (method === 'GET' && pathname === '/api/incidents') {
        const actor = requireAuth(req, urlObj, 'incidents:read');
        const list = store
          .getState()
          .incidents.filter((i) => canAccessEvRegion(actor, i.evRegion))
          .map((i) => ({ ...i, deadlines: evaluateEvIncidentDeadlines(i) }));
        return sendJson(res, 200, { incidents: list });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const actor = requireAuth(req, urlObj, 'incidents:write');
        const body = await readJsonBody(req);
        const st = store.getState().stations.find((s) => s.id === body.stationId);
        if (!st) throw createError(404, 'STATION_NOT_FOUND', `Station "${body.stationId}" not found`);
        enforceRegionAccess(actor, st.evRegion);

        const incident = store.mutate((state) => {
          const detectedAt = body.detectedAt || new Date().toISOString();
          const incidentType = String(body.incidentType || 'COORDINATED_V2G_LOAD_ATTACK').toUpperCase();
          const dl = evaluateEvIncidentDeadlines({ incidentType, detectedAt });
          const rec = {
            id: randomId('ev_inc'),
            stationId: st.id,
            evRegion: st.evRegion,
            incidentType,
            title: String(body.title || 'EV Grid / NIS2 Cyber Incident').trim(),
            description: String(body.description || '').trim(),
            detectedAt,
            regulatorNotifiedAt: body.regulatorNotifiedAt || null,
            utilityDeadlineAt: dl.utilityDeadlineAt,
            nis2CisaDeadlineAt: dl.nis2CisaDeadlineAt,
            fullReportDeadlineAt: dl.fullReportDeadlineAt,
            status: 'OPEN',
            createdBy: actor.id,
            closedBy: null,
            closedAt: null,
            certificate: null,
            createdAt: new Date().toISOString(),
          };
          state.incidents.unshift(rec);
          appendAudit(state, {
            action: 'EV_INCIDENT_OPENED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: st.evRegion,
            resourceType: 'incident',
            resourceId: rec.id,
            summary: `Opened ${rec.incidentType} incident: ${rec.title}`,
          });
          return rec;
        });

        emitLive('incident.opened', { incidentId: incident.id, incidentType: incident.incidentType }, st.evRegion);
        return sendJson(res, 201, { incident, deadlines: evaluateEvIncidentDeadlines(incident) });
      }

      const incCloseMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/);
      if (method === 'POST' && incCloseMatch) {
        const actor = requireAuth(req, urlObj, 'incidents:close');
        const body = await readJsonBody(req);
        const incId = incCloseMatch[1];
        const existing = store.getState().incidents.find((i) => i.id === incId);
        if (!existing) throw createError(404, 'INCIDENT_NOT_FOUND', `Incident "${incId}" not found`);
        enforceRegionAccess(actor, existing.evRegion);
        enforceDualControlSoD(actor, existing.createdBy, 'grid incident closure');
        if (!body.regulatorNotified && !existing.regulatorNotifiedAt) {
          throw createError(
            409,
            'REGULATOR_NOTICE_REQUIRED',
            'EU NIS2 CSIRT / US DOE OE-417 notification confirmation required before closing grid incident'
          );
        }
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'GRID_CYBER_INCIDENT_CLOSED', [
          'GRID_CYBER_INCIDENT_CLOSED',
        ]);

        const updated = store.mutate((state) => {
          const target = state.incidents.find((i) => i.id === incId);
          const now = new Date().toISOString();
          target.regulatorNotifiedAt = target.regulatorNotifiedAt || now;
          target.resolutionNote = String(body.resolutionNote || 'Regulator notified and charger fleet stabilized').trim();
          target.status = 'CLOSED';
          target.closedBy = actor.id;
          target.closedAt = now;
          target.esig = esig;
          target.certificate = signCertificate(state, 'EVIN1', {
            incidentId: target.id,
            stationId: target.stationId,
            incidentType: target.incidentType,
            regulatorNotifiedAt: target.regulatorNotifiedAt,
            closedBy: actor.id,
            signatureMeaning: esig.signatureMeaning,
            closedAt: now,
          });
          metrics.certificatesIssued += 1;
          appendAudit(state, {
            action: 'EV_INCIDENT_CLOSED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.evRegion,
            resourceType: 'incident',
            resourceId: target.id,
            summary: `Closed ${target.incidentType} incident with EVIN1`,
          });
          return target;
        });

        emitLive('incident.closed', { incidentId: updated.id, kid: updated.certificate.kid }, updated.evRegion);
        return sendJson(res, 200, { incident: updated, certificate: updated.certificate });
      }

      // --- VENDORS / CHARGER OEMS / EMSP ROAMING PARTNERS ---
      if (method === 'GET' && pathname === '/api/vendors') {
        const actor = requireAuth(req, urlObj, 'vendors:read');
        const list = store.getState().vendors.filter((v) => canAccessEvRegion(actor, v.evRegion));
        return sendJson(res, 200, { vendors: list });
      }

      if (method === 'POST' && pathname === '/api/vendors') {
        const actor = requireAuth(req, urlObj, 'vendors:write');
        const body = await readJsonBody(req);
        const st = store.getState().stations.find((s) => s.id === body.stationId);
        if (!st) throw createError(404, 'STATION_NOT_FOUND', `Station "${body.stationId}" not found`);
        enforceRegionAccess(actor, st.evRegion);

        const vendor = store.mutate((state) => {
          const rec = {
            id: randomId('ev_vnd'),
            stationId: st.id,
            evRegion: st.evRegion,
            name: String(body.name || 'Charger OEM / eMSP Partner').trim(),
            category: String(body.category || 'CHARGER_OEM_PKI_PARTNER').toUpperCase(),
            ocpp3Certified: Boolean(body.ocpp3Certified),
            iso15118Compliant: Boolean(body.iso15118Compliant),
            signedFirmwareSbomProvided: Boolean(body.signedFirmwareSbomProvided),
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            approvedBy: null,
            approvedAt: null,
            certificate: null,
            createdAt: new Date().toISOString(),
          };
          state.vendors.unshift(rec);
          appendAudit(state, {
            action: 'EV_VENDOR_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: st.evRegion,
            resourceType: 'vendor',
            resourceId: rec.id,
            summary: `Registered EV partner ${rec.name} (${rec.category})`,
          });
          return rec;
        });
        return sendJson(res, 201, { vendor });
      }

      const vndApproveMatch = pathname.match(/^\/api\/vendors\/([^/]+)\/approve$/);
      if (method === 'POST' && vndApproveMatch) {
        const actor = requireAuth(req, urlObj, 'vendors:approve');
        const body = await readJsonBody(req);
        const vndId = vndApproveMatch[1];
        const existing = store.getState().vendors.find((v) => v.id === vndId);
        if (!existing) throw createError(404, 'VENDOR_NOT_FOUND', `Vendor "${vndId}" not found`);
        enforceRegionAccess(actor, existing.evRegion);
        enforceDualControlSoD(actor, existing.createdBy, 'EV vendor approval');
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'CHARGER_OEM_EMSP_APPROVED', [
          'CHARGER_OEM_EMSP_APPROVED',
        ]);

        const updated = store.mutate((state) => {
          const target = state.vendors.find((v) => v.id === vndId);
          const now = new Date().toISOString();
          target.ocpp3Certified = body.ocpp3Certified !== undefined ? Boolean(body.ocpp3Certified) : true;
          target.iso15118Compliant = body.iso15118Compliant !== undefined ? Boolean(body.iso15118Compliant) : true;
          target.signedFirmwareSbomProvided =
            body.signedFirmwareSbomProvided !== undefined ? Boolean(body.signedFirmwareSbomProvided) : true;
          target.status = 'APPROVED';
          target.approvedBy = actor.id;
          target.approvedAt = now;
          target.esig = esig;
          target.certificate = signCertificate(state, 'EVVN1', {
            vendorId: target.id,
            stationId: target.stationId,
            category: target.category,
            approvedBy: actor.id,
            signatureMeaning: esig.signatureMeaning,
            approvedAt: now,
          });
          metrics.certificatesIssued += 1;
          appendAudit(state, {
            action: 'EV_VENDOR_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.evRegion,
            resourceType: 'vendor',
            resourceId: target.id,
            summary: `Approved EV partner ${target.name} with EVVN1`,
          });
          return target;
        });

        emitLive('vendor.approved', { vendorId: updated.id, kid: updated.certificate.kid }, updated.evRegion);
        return sendJson(res, 200, { vendor: updated, certificate: updated.certificate });
      }

      // --- WAIVERS (NON-WAIVABLE STATUTORY GUARD) ---
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, urlObj, 'waivers:read');
        const list = store.getState().waivers.filter((w) => canAccessEvRegion(actor, w.evRegion));
        return sendJson(res, 200, { waivers: list });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, urlObj, 'waivers:write');
        const body = await readJsonBody(req);
        const st = store.getState().stations.find((s) => s.id === body.stationId);
        if (!st) throw createError(404, 'STATION_NOT_FOUND', `Station "${body.stationId}" not found`);
        enforceRegionAccess(actor, st.evRegion);
        const code = String(body.controlCode || '').toUpperCase();
        if (NON_WAIVABLE_CODES.has(code)) {
          throw createError(
            403,
            'STATUTORY_NON_WAIVABLE',
            `Control "${code}" is a non-waivable mandate (OCPP Profile 3 mTLS / Signed Firmware / NIS2 Incident Notice)`
          );
        }
        if (!MANDATORY_CONTROLS.some((c) => c.code === code)) {
          throw createError(400, 'INVALID_CONTROL_CODE', `Unknown controlCode "${code}"`);
        }

        const waiver = store.mutate((state) => {
          const ttlDays = Math.min(90, Math.max(1, Number(body.ttlDays || 30)));
          const rec = {
            id: randomId('ev_waiv'),
            stationId: st.id,
            evRegion: st.evRegion,
            controlCode: code,
            compensatingControl: String(body.compensatingControl || 'Equivalent grid-edge compensating safeguard').trim(),
            expiresAt: new Date(Date.now() + ttlDays * 24 * 3600 * 1000).toISOString(),
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            approvedBy: null,
            approvedAt: null,
            certificate: null,
            createdAt: new Date().toISOString(),
          };
          state.waivers.unshift(rec);
          appendAudit(state, {
            action: 'WAIVER_REQUESTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: st.evRegion,
            resourceType: 'waiver',
            resourceId: rec.id,
            summary: `Requested compensating waiver for ${code}`,
          });
          return rec;
        });
        return sendJson(res, 201, { waiver });
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        const actor = requireAuth(req, urlObj, 'waivers:approve');
        const body = await readJsonBody(req);
        const wId = waiverApproveMatch[1];
        const existing = store.getState().waivers.find((w) => w.id === wId);
        if (!existing) throw createError(404, 'WAIVER_NOT_FOUND', `Waiver "${wId}" not found`);
        enforceRegionAccess(actor, existing.evRegion);
        enforceDualControlSoD(actor, existing.createdBy, 'waiver approval');
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'EV_ALTERNATIVE_WAIVER_APPROVED', [
          'EV_ALTERNATIVE_WAIVER_APPROVED',
        ]);

        const updated = store.mutate((state) => {
          const target = state.waivers.find((w) => w.id === wId);
          const now = new Date().toISOString();
          target.status = 'APPROVED';
          target.approvedBy = actor.id;
          target.approvedAt = now;
          target.esig = esig;
          target.certificate = signCertificate(state, 'EVWA1', {
            waiverId: target.id,
            stationId: target.stationId,
            controlCode: target.controlCode,
            expiresAt: target.expiresAt,
            approvedBy: actor.id,
            signatureMeaning: esig.signatureMeaning,
            approvedAt: now,
          });
          metrics.certificatesIssued += 1;
          appendAudit(state, {
            action: 'WAIVER_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.evRegion,
            resourceType: 'waiver',
            resourceId: target.id,
            summary: `Approved waiver ${target.id} for ${target.controlCode} with EVWA1`,
          });
          return target;
        });
        return sendJson(res, 200, { waiver: updated, certificate: updated.certificate });
      }

      const waiverRevokeMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && waiverRevokeMatch) {
        const actor = requireAuth(req, urlObj, 'waivers:approve');
        const wId = waiverRevokeMatch[1];
        const existing = store.getState().waivers.find((w) => w.id === wId);
        if (!existing) throw createError(404, 'WAIVER_NOT_FOUND', `Waiver "${wId}" not found`);
        enforceRegionAccess(actor, existing.evRegion);
        const updated = store.mutate((state) => {
          const target = state.waivers.find((w) => w.id === wId);
          target.status = 'REVOKED';
          target.revokedBy = actor.id;
          target.revokedAt = new Date().toISOString();
          appendAudit(state, {
            action: 'WAIVER_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.evRegion,
            resourceType: 'waiver',
            resourceId: target.id,
            summary: `Revoked waiver ${target.id}`,
          });
          return target;
        });
        return sendJson(res, 200, { waiver: updated });
      }

      // --- GOVERNANCE FREEZE & 24H RADAR ---
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, urlObj, 'governance:freeze');
        const body = await readJsonBody(req);
        const freeze = Boolean(body.freeze);
        const gov = store.mutate((state) => {
          state.governance.globalFreeze = freeze;
          state.governance.freezeReason = freeze ? String(body.reason || 'Utility / Grid Emergency Load Hold').trim() : null;
          state.governance.frozenAt = freeze ? new Date().toISOString() : null;
          state.governance.frozenBy = freeze ? actor.id : null;
          appendAudit(state, {
            action: freeze ? 'GLOBAL_GRID_FREEZE_ENABLED' : 'GLOBAL_GRID_FREEZE_CLEARED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'governance',
            resourceId: 'global',
            summary: freeze ? `Freeze enabled: ${state.governance.freezeReason}` : 'Freeze cleared',
          });
          return state.governance;
        });
        emitLive('governance.freeze', gov, 'ALL');
        return sendJson(res, 200, { governance: gov });
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, urlObj, 'radar:run');
        const stateSnap = store.getState();
        if (stateSnap.governance.lastRadarRunAt) {
          const elapsed = Date.now() - new Date(stateSnap.governance.lastRadarRunAt).getTime();
          if (elapsed < RADAR_COOLDOWN_MS) {
            throw createError(429, 'RADAR_COOLDOWN_ACTIVE', 'Posture Radar sweep is limited to once per 24 hours', {
              retryAfterSeconds: Math.ceil((RADAR_COOLDOWN_MS - elapsed) / 1000),
            });
          }
        }
        const result = store.mutate((state) => {
          const summary = computePortfolioSummary(state, actor.regionScope);
          const now = new Date().toISOString();
          const cert = signCertificate(state, 'EVPR1', {
            regionScope: summary.regionScope,
            totalStations: summary.totalStations,
            passedStations: summary.passedStations,
            blockedStations: summary.blockedStations,
            totalBlockers: summary.totalBlockers,
            totalExposureCents: summary.totalExposureCents,
            sweptBy: actor.id,
            sweptAt: now,
          });
          metrics.certificatesIssued += 1;
          state.governance.lastRadarRunAt = now;
          state.governance.lastRadarCert = cert;
          appendAudit(state, {
            action: 'POSTURE_RADAR_SWEPT',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: summary.regionScope,
            resourceType: 'radar',
            resourceId: cert.kid,
            summary: `Posture Radar completed (${summary.passedStations}/${summary.totalStations} PASS)`,
          });
          return { summary, certificate: cert };
        });
        emitLive('radar.completed', { passed: result.summary.passedStations, total: result.summary.totalStations }, actor.regionScope);
        return sendJson(res, 200, result);
      }

      // --- JWKS ROTATION ---
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, urlObj, 'keys:rotate');
        const nextKey = store.mutate((state) => {
          const k = rotateSigningKey(state, actor);
          appendAudit(state, {
            action: 'SIGNING_KEY_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'signing_key',
            resourceId: k.kid,
            summary: `Rotated Ed25519 signing key to ${k.kid}`,
          });
          return k;
        });
        return sendJson(res, 200, { activeKid: nextKey.kid, jwks: getJwksDocument(store.getState()) });
      }

      // --- 10-YR AES-256-GCM AAD VAULT ---
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, urlObj, 'vault:read');
        const records = ((store.getState().vault && store.getState().vault.records) || [])
          .filter((r) => canAccessEvRegion(actor, r.evRegion))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, { activeKekId: store.getState().vault.activeKekId, records });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, urlObj, 'vault:write');
        const body = await readJsonBody(req);
        let evRegion = body.evRegion ? String(body.evRegion).toUpperCase() : null;
        if (!evRegion && body.stationId) {
          const st = store.getState().stations.find((s) => s.id === body.stationId);
          if (st) evRegion = st.evRegion;
        }
        evRegion = evRegion || (actor.regionScope !== 'ALL' ? actor.regionScope : 'US_NEVI_23CFR680');
        enforceRegionAccess(actor, evRegion);

        const meta = store.mutate((state) => {
          const saved = storeVaultDocument(state, { ...body, evRegion }, actor);
          appendAudit(state, {
            action: 'VAULT_DOCUMENT_STORED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: evRegion,
            resourceType: 'vault',
            resourceId: saved.id,
            summary: `Encrypted EV PKI evidence "${saved.title}" (${saved.retentionMonths}m retention)`,
          });
          return saved;
        });
        return sendJson(res, 201, { record: meta });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, urlObj, 'vault:rotate');
        const resRot = store.mutate((state) => {
          const out = rotateVaultKek(state, actor);
          appendAudit(state, {
            action: 'VAULT_KEK_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'vault',
            resourceId: out.newKekId,
            summary: `Rotated vault KEK (${out.rewrapped} DEKs rewrapped)`,
          });
          return out;
        });
        return sendJson(res, 200, resRot);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'GET' && vaultDecryptMatch) {
        const actor = requireAuth(req, urlObj, 'vault:decrypt');
        const recId = vaultDecryptMatch[1];
        const rawRec = (store.getState().vault.records || []).find((r) => r.id === recId);
        if (rawRec) enforceRegionAccess(actor, rawRec.evRegion);
        const decrypted = decryptVaultDocument(store.getState(), recId);
        return sendJson(res, 200, { record: decrypted });
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, urlObj, 'vault:hold');
        const body = await readJsonBody(req);
        const recId = vaultHoldMatch[1];
        const rawRec = (store.getState().vault.records || []).find((r) => r.id === recId);
        if (rawRec) enforceRegionAccess(actor, rawRec.evRegion);
        const meta = store.mutate((state) => {
          const out = setVaultLegalHold(state, recId, body.hold !== false, body.reason);
          appendAudit(state, {
            action: out.legalHold ? 'VAULT_LEGAL_HOLD_SET' : 'VAULT_LEGAL_HOLD_RELEASED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: out.evRegion,
            resourceType: 'vault',
            resourceId: out.id,
            summary: `Vault legal hold ${out.legalHold ? 'ENABLED' : 'CLEARED'} for ${out.id}`,
          });
          return out;
        });
        return sendJson(res, 200, { record: meta });
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, urlObj, 'vault:shred');
        const body = await readJsonBody(req);
        const recId = vaultShredMatch[1];
        const rawRec = (store.getState().vault.records || []).find((r) => r.id === recId);
        if (rawRec) enforceRegionAccess(actor, rawRec.evRegion);
        const meta = store.mutate((state) => {
          const out = shredVaultDocument(state, recId, { overrideRetention: Boolean(body.overrideRetention) });
          appendAudit(state, {
            action: 'VAULT_DOCUMENT_SHREDDED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: out.evRegion,
            resourceType: 'vault',
            resourceId: out.id,
            summary: `Cryptographically shredded vault record ${out.id}`,
          });
          return out;
        });
        return sendJson(res, 200, { record: meta });
      }

      // --- EXTERNAL UTILITY / REGULATOR / CHARGER-OEM PORTAL (EVXP1) ---
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, urlObj, 'portal:admin');
        const list = store
          .getState()
          .portalInvites.filter((i) => canAccessEvRegion(actor, i.evRegion))
          .map(({ pinHash, ...safe }) => safe);
        return sendJson(res, 200, { invites: list });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, urlObj, 'portal:admin');
        const body = await readJsonBody(req);
        const st = store.getState().stations.find((s) => s.id === body.stationId);
        if (!st) throw createError(404, 'STATION_NOT_FOUND', `Station "${body.stationId}" not found`);
        enforceRegionAccess(actor, st.evRegion);
        const pin = String(body.pin || '').trim();
        if (pin.length < 6) throw createError(400, 'WEAK_PORTAL_PIN', 'Portal access PIN must be at least 6 characters');

        const invite = store.mutate((state) => {
          const ttlHours = Math.min(720, Math.max(1, Number(body.ttlHours || 72)));
          const rec = {
            id: randomId('pinv'),
            stationId: st.id,
            evRegion: st.evRegion,
            recipientName: String(body.recipientName || 'Utility / DOT NEVI Inspector').trim(),
            recipientRole: String(body.recipientRole || 'UTILITY_REGULATOR_INSPECTOR').toUpperCase(),
            pinHash: hashSecretPin(pin),
            status: 'ACTIVE',
            expiresAt: new Date(Date.now() + ttlHours * 3600 * 1000).toISOString(),
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          state.portalInvites.unshift(rec);
          appendAudit(state, {
            action: 'PORTAL_INVITE_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: st.evRegion,
            resourceType: 'portal_invite',
            resourceId: rec.id,
            summary: `Created portal invite for ${rec.recipientName} (${rec.recipientRole})`,
          });
          return rec;
        });
        const { pinHash, ...safe } = invite;
        return sendJson(res, 201, { invite: safe });
      }

      const inviteRevokeMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && inviteRevokeMatch) {
        const actor = requireAuth(req, urlObj, 'portal:admin');
        const body = await readJsonBody(req);
        const invId = inviteRevokeMatch[1];
        const existing = store.getState().portalInvites.find((i) => i.id === invId);
        if (!existing) throw createError(404, 'INVITE_NOT_FOUND', `Invite "${invId}" not found`);
        enforceRegionAccess(actor, existing.evRegion);
        store.mutate((state) => {
          const target = state.portalInvites.find((i) => i.id === invId);
          target.status = 'REVOKED';
          target.revokedAt = new Date().toISOString();
          if (body.jti) state.revokedJtis.push(String(body.jti));
          appendAudit(state, {
            action: 'PORTAL_INVITE_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.evRegion,
            resourceType: 'portal_invite',
            resourceId: target.id,
            summary: `Revoked portal invite ${target.id}`,
          });
        });
        return sendJson(res, 200, { ok: true, inviteId: invId, status: 'REVOKED' });
      }

      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const invite = (store.getState().portalInvites || []).find((i) => i.id === body.inviteId);
        if (!invite || invite.status !== 'ACTIVE') {
          throw createError(401, 'PORTAL_AUTH_FAILED', 'Invalid or revoked portal invite');
        }
        if (new Date(invite.expiresAt).getTime() < Date.now()) {
          throw createError(401, 'PORTAL_INVITE_EXPIRED', 'Portal invite has expired');
        }
        if (!verifySecretPin(body.pin, invite.pinHash)) {
          throw createError(401, 'PORTAL_AUTH_FAILED', 'Invalid portal PIN');
        }
        const signed = signPortalToken(
          store.getState(),
          {
            inviteId: invite.id,
            stationId: invite.stationId,
            evRegion: invite.evRegion,
            recipientName: invite.recipientName,
            recipientRole: invite.recipientRole,
          },
          3600
        );
        return sendJson(res, 200, { token: signed.token, session: signed.payload });
      }

      function requirePortalSession() {
        const tok =
          req.headers['x-portal-token'] ||
          (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
            ? req.headers.authorization.slice(7).trim()
            : null);
        const check = verifyPortalToken(store.getState(), tok);
        if (!check.valid) throw createError(401, 'PORTAL_UNAUTHORIZED', `Portal token invalid: ${check.reason}`);
        return check;
      }

      if (method === 'GET' && pathname === '/api/portal/view') {
        const { payload } = requirePortalSession();
        const st = store.getState().stations.find((s) => s.id === payload.stationId);
        if (!st) throw createError(404, 'STATION_NOT_FOUND', 'Station not found');
        const gate = evaluateStationGate(store.getState(), st.id);
        const controls = store.getState().controls.filter((c) => c.stationId === st.id);
        const assets = store.getState().evseAssets.filter((a) => a.stationId === st.id);
        const questions = store.getState().portalQuestions.filter((q) => q.stationId === st.id);
        return sendJson(res, 200, {
          session: {
            recipientName: payload.recipientName,
            recipientRole: payload.recipientRole,
            stationId: st.id,
          },
          station: {
            id: st.id,
            name: st.name,
            stationRegistryId: st.stationRegistryId,
            chargerTier: st.chargerTier,
            evRegion: st.evRegion,
            status: st.status,
          },
          gate,
          controls: controls.map((c) => ({ code: c.code, pillar: c.pillar, title: c.title, status: c.status })),
          evseAssets: assets.map((a) => ({
            id: a.id,
            evseId: a.evseId,
            name: a.name,
            ocppSecurityProfile: a.ocppSecurityProfile,
            iso15118PkiValid: a.iso15118PkiValid,
            uptimeBps: a.uptimeBps,
            status: a.status,
          })),
          questions,
        });
      }

      if (method === 'POST' && pathname === '/api/portal/questions') {
        const { payload } = requirePortalSession();
        const body = await readJsonBody(req);
        const text = String(body.question || '').trim();
        if (!text) throw createError(400, 'EMPTY_QUESTION', 'Question text is required');
        const q = store.mutate((state) => {
          const item = {
            id: randomId('pq'),
            stationId: payload.stationId,
            askedBy: payload.recipientName,
            recipientRole: payload.recipientRole,
            question: text,
            createdAt: new Date().toISOString(),
          };
          state.portalQuestions.unshift(item);
          appendAudit(state, {
            action: 'PORTAL_QUESTION_SUBMITTED',
            actorId: payload.inviteId,
            actorRole: payload.recipientRole,
            regionScope: payload.evRegion,
            resourceType: 'portal_question',
            resourceId: item.id,
            summary: `External portal question from ${payload.recipientName}`,
          });
          return item;
        });
        return sendJson(res, 201, { question: q });
      }

      if (method === 'POST' && pathname === '/api/portal/vendor-submission') {
        const { payload } = requirePortalSession();
        const body = await readJsonBody(req);
        const vendor = store.mutate((state) => {
          const rec = {
            id: randomId('ev_vnd'),
            stationId: payload.stationId,
            evRegion: payload.evRegion,
            name: String(body.name || payload.recipientName).trim(),
            category: String(body.category || 'CHARGER_OEM_PKI_PARTNER').toUpperCase(),
            ocpp3Certified: Boolean(body.ocpp3Certified),
            iso15118Compliant: Boolean(body.iso15118Compliant),
            signedFirmwareSbomProvided: Boolean(body.signedFirmwareSbomProvided),
            status: 'PENDING_APPROVAL',
            createdBy: `portal:${payload.inviteId}`,
            approvedBy: null,
            approvedAt: null,
            certificate: null,
            createdAt: new Date().toISOString(),
          };
          state.vendors.unshift(rec);
          appendAudit(state, {
            action: 'PORTAL_VENDOR_SUBMITTED',
            actorId: payload.inviteId,
            actorRole: payload.recipientRole,
            regionScope: payload.evRegion,
            resourceType: 'vendor',
            resourceId: rec.id,
            summary: `External partner submission "${rec.name}" awaiting CPO Director approval`,
          });
          return rec;
        });
        return sendJson(res, 201, { vendor });
      }

      // --- WEBHOOKS ---
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, urlObj, 'webhooks:read');
        return sendJson(res, 200, {
          webhooks: store.getState().webhooks,
          deliveries: store.getState().webhookDeliveries.slice(0, 50),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, urlObj, 'webhooks:write');
        const body = await readJsonBody(req);
        const hook = store.mutate((state) => {
          const h = createWebhook(state, body, { allowLoopback: allowLoopbackWebhooks });
          appendAudit(state, {
            action: 'WEBHOOK_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook',
            resourceId: h.id,
            summary: `Created webhook ${h.name} -> ${h.url}`,
          });
          return h;
        });
        return sendJson(res, 201, { webhook: hook });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, urlObj, 'webhooks:write');
        const whId = whRotateMatch[1];
        const hook = store.mutate((state) => {
          const h = rotateWebhookSecret(state, whId);
          appendAudit(state, {
            action: 'WEBHOOK_SECRET_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook',
            resourceId: h.id,
            summary: `Rotated dual-secret HMAC key for webhook ${h.id}`,
          });
          return h;
        });
        return sendJson(res, 200, { webhook: hook });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requireAuth(req, urlObj, 'webhooks:write');
        const del = await replayDelivery(store.getState(), whReplayMatch[1], {
          allowLoopback: allowLoopbackWebhooks,
        });
        store.save();
        return sendJson(res, 200, { delivery: del });
      }

      // --- EXPORTS ---
      if (method === 'GET' && pathname === '/api/exports/stations.csv') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', exportStationsCsv(store.getState(), actor), {
          'Content-Disposition': 'attachment; filename="evsecforge-stations.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/evse-assets.csv') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', exportEvseAssetsCsv(store.getState(), actor), {
          'Content-Disposition': 'attachment; filename="evsecforge-evse-assets.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/firmware-pki.csv') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', exportFirmwarePkiCsv(store.getState(), actor), {
          'Content-Disposition': 'attachment; filename="evsecforge-firmware-pki.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', exportIncidentsCsv(store.getState(), actor), {
          'Content-Disposition': 'attachment; filename="evsecforge-incidents.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/dossier.json') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const stationId = urlObj.searchParams.get('stationId') || null;
        return sendJson(res, 200, buildRegulatoryDossierJson(store.getState(), actor, stationId));
      }

      if (method === 'GET' && pathname === '/api/exports/dossier.html') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const stationId = urlObj.searchParams.get('stationId') || null;
        const html = exportDossierHtml(store.getState(), actor, stationId);
        return sendBuffer(res, 200, 'text/html; charset=utf-8', Buffer.from(html, 'utf8'));
      }

      // --- AUDIT LOG ---
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, urlObj, 'audit:read');
        const entries = (store.getState().auditLog || []).filter((e) => canAccessEvRegion(actor, e.regionScope));
        return sendJson(res, 200, {
          integrity: verifyAuditChain(store.getState().auditLog || []),
          entries: entries.slice(-200).reverse(),
        });
      }

      return sendJson(res, 404, { error: 'NOT_FOUND', message: `Route ${method} ${pathname} not found` });
    } catch (err) {
      metrics.errorsTotal += 1;
      const status = err.status || 500;
      const payload = {
        error: err.code || 'INTERNAL_ERROR',
        message: err.message || 'Internal server error',
      };
      if (err.reasons) payload.reasons = err.reasons;
      if (err.retryAfterSeconds) payload.retryAfterSeconds = err.retryAfterSeconds;
      return sendJson(res, status, payload);
    }
  }

  const server = http.createServer(handleRequest);

  return {
    server,
    store,
    sseHub,
    listen(port = Number(process.env.PORT || 4123), host = '127.0.0.1') {
      return new Promise((resolve) => {
        server.listen(port, host, () => {
          const addr = server.address();
          resolve({ port: addr.port, host: addr.address, url: `http://${addr.address}:${addr.port}` });
        });
      });
    },
    close() {
      sseHub.closeAll();
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections();
      }
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

if (require.main === module) {
  const instance = createEvSecServer({
    allowLoopbackWebhooks: process.env.EVSECFORGE_ALLOW_LOOPBACK_WEBHOOKS === '1',
  });
  instance.listen().then(({ url }) => {
    console.log(`EVSecForge running at ${url}`);
  });
}

module.exports = { createEvSecServer };
