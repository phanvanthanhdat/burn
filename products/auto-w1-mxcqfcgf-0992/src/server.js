'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { StateStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createSeedState } = require('./seed');
const {
  assertNoPrototypePollution,
  randomId,
  ensureSigningKeys,
  rotateSigningKey,
  getJwksDocument,
  verifyCertificateToken,
  appendAuditEvent,
  verifyAuditChain,
  authenticateRequest,
  requirePermission,
  requireTwoFactorEsig,
  createPortalToken,
  verifyPortalToken,
} = require('./security');
const {
  validateEiaPlantCode,
  validateNercNcrId,
  validateEntsoeEicCode,
  validateLfdi,
  deriveSfdiFromLfdi,
  validateSfdi,
  validateSunSpecModels,
  classifySolarRegulatoryScope,
  evaluatePkiAndFleetMetrics,
  evaluateInverterOtGate,
  evaluateFirmwareOtaGate,
  computeSolarIncidentExposure,
} = require('./solarsec-engine');
const {
  NON_WAIVABLE_CONTROLS,
  createDefaultControls,
  computePlantReadiness,
  runAuditRegressionGate,
  runRadarSweep,
  issueTypedCertificate,
} = require('./compliance-engine');
const {
  sanitizeVaultMeta,
  storeVaultDocument,
  decryptVaultDocument,
  setVaultLegalHold,
  rotateVaultKek,
  shredVaultDocument,
} = require('./vault-engine');
const {
  sanitizeWebhook,
  createWebhook,
  rotateWebhookSecret,
  emitWebhookEvent,
  replayDelivery,
} = require('./webhook-engine');
const {
  buildControlsCsv,
  buildInverterGateCsv,
  buildIncidentsCsv,
  buildA4DossierHtml,
} = require('./exporters');
const { buildOpenApiSpec } = require('./openapi');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 1024 * 1024; // 1 MB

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
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function sendError(res, err) {
  const status = err && Number.isInteger(err.status) ? err.status : 500;
  const code = (err && err.code) || (status === 500 ? 'INTERNAL_ERROR' : 'REQUEST_ERROR');
  sendJson(res, status, {
    error: {
      code,
      message: (err && err.message) || 'Unexpected server error',
    },
  });
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        const err = new Error('Request payload exceeds 1 MB limit');
        err.status = 413;
        err.code = 'PAYLOAD_TOO_LARGE';
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(raw);
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err && err.code === 'PROTOTYPE_POLLUTION_BLOCKED') {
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

function serveStaticFile(res, fileName) {
  const resolved = path.resolve(PUBLIC_DIR, fileName);
  if (!resolved.startsWith(path.resolve(PUBLIC_DIR))) {
    sendJson(res, 403, { error: { code: 'FORBIDDEN_PATH', message: 'Access denied' } });
    return;
  }
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
    sendJson(res, 404, { error: { code: 'NOT_FOUND', message: 'Static asset not found' } });
    return;
  }
  const ext = path.extname(resolved).toLowerCase();
  const content = fs.readFileSync(resolved);
  const headers = {
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-cache',
  };
  if (ext === '.html') {
    headers['X-Frame-Options'] = 'DENY';
    headers['Content-Security-Policy'] =
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
  }
  res.writeHead(200, headers);
  res.end(content);
}

function createServer(options = {}) {
  const dataDir = options.dataDir || process.env.SOLARSEC_DATA_DIR || path.join(__dirname, '..', 'data');
  const port = options.port !== undefined ? options.port : Number(process.env.PORT || 4292);
  const store = new StateStore({ dataDir, createInitialState: createSeedState });
  const state = store.load();
  const sse = new SseHub();

  function persistAndNotify(event, payload) {
    store.save();
    if (event) {
      sse.broadcast(event, payload);
      emitWebhookEvent(state, event, payload).then(() => store.save()).catch(() => {});
    }
  }

  const server = http.createServer(async (req, res) => {
    try {
      const parsedUrl = new URL(req.url || '/', 'http://127.0.0.1');
      const pathname = parsedUrl.pathname;
      const method = (req.method || 'GET').toUpperCase();

      // Public static UI, portal, and embeddable widget routes
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        serveStaticFile(res, 'index.html');
        return;
      }
      if (method === 'GET' && pathname === '/portal') {
        serveStaticFile(res, 'portal.html');
        return;
      }
      if (method === 'GET' && /^\/(styles\.css|app\.js|portal\.js|widget\.js|portal\.html)$/.test(pathname)) {
        serveStaticFile(res, pathname.slice(1));
        return;
      }

      // Public health, JWKS, OpenAPI, and public trust widget summary
      if (method === 'GET' && pathname === '/health') {
        const activeKey = ensureSigningKeys(state);
        const chain = verifyAuditChain(state.auditLog);
        sendJson(res, 200, {
          status: 'OK',
          service: 'SolarSecForge',
          version: '1.0.0',
          activeSigningKid: activeKey.kid,
          emergencyGridFreeze: Boolean(state.governance && state.governance.emergencyGridFreeze),
          plantCount: state.plants.length,
          auditChainValid: chain.valid,
          auditEvents: chain.checked,
          timestamp: new Date().toISOString(),
        });
        return;
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        sendJson(res, 200, getJwksDocument(state));
        return;
      }

      if (method === 'GET' && pathname === '/openapi.json') {
        sendJson(res, 200, buildOpenApiSpec(req.headers.host, port));
        return;
      }

      if (method === 'GET' && pathname === '/api/v1/public/widget-badge') {
        const plantId = parsedUrl.searchParams.get('plantId') || (state.plants[0] && state.plants[0].id);
        const plant = state.plants.find((p) => p.id === plantId);
        if (!plant) {
          sendJson(res, 404, { error: { code: 'PLANT_NOT_FOUND', message: 'Plant not found' } });
          return;
        }
        const readiness = computePlantReadiness(state, plant.id);
        sendJson(
          res,
          200,
          {
            service: 'SolarSecForge',
            plantName: plant.name,
            eiaPlantCode: plant.eiaPlantCode,
            overallScore: readiness.overallScore,
            certificationReady: readiness.certificationReady,
            frameworks: plant.scope.applicableFrameworks.slice(0, 4),
            verifiedAt: readiness.computedAt,
          },
          { 'Access-Control-Allow-Origin': '*' }
        );
        return;
      }

      // Public Zero-Leakage External Utility / TSO / OEM Portal View (Token + Optional PIN)
      if (method === 'GET' && pathname === '/api/v1/portal/view') {
        const token = parsedUrl.searchParams.get('token') || req.headers['x-portal-token'];
        const pin = parsedUrl.searchParams.get('pin') || req.headers['x-portal-pin'];
        const { payload, record } = verifyPortalToken(state, token, pin);
        const plant = state.plants.find((p) => p.id === payload.plantId);
        if (!plant) {
          sendJson(res, 404, { error: { code: 'PLANT_NOT_FOUND', message: 'Plant not found' } });
          return;
        }
        const readiness = computePlantReadiness(state, plant.id);
        const publicCerts = (state.certificates || [])
          .filter((c) => c.plantId === plant.id)
          .slice(0, 10)
          .map((c) => ({
            id: c.id,
            certType: c.certType,
            kid: c.kid,
            issuedAt: c.issuedAt,
            digestSha256: c.digestSha256,
            summary: c.summary,
            token: c.token,
          }));
        // STRICT ZERO-LEAKAGE PROJECTION: Never expose internal notes, vault contents, API keys, webhooks, or internal audit logs
        sendJson(res, 200, {
          portalAudience: record.audience,
          portalLabel: record.label,
          expiresAt: record.expiresAt,
          plant: {
            id: plant.id,
            name: plant.name,
            operator: plant.operator,
            jurisdiction: plant.jurisdiction,
            eiaPlantCode: plant.eiaPlantCode,
            nercNcrId: plant.nercNcrId,
            entsoeEicCode: plant.entsoeEicCode,
            acCapacityMw: plant.acCapacityMw,
            dcCapacityMw: plant.dcCapacityMw,
            interconnectionKv: plant.interconnectionKv,
            balancingAuthority: plant.balancingAuthority,
            criticalityTier: plant.scope.criticalityTier,
            applicableFrameworks: plant.scope.applicableFrameworks,
          },
          posture: {
            overallScore: readiness.overallScore,
            controlScorePct: readiness.controlScorePct,
            inverterScorePct: readiness.inverterScorePct,
            pkiScorePct: readiness.pkiScorePct,
            certificationReady: readiness.certificationReady,
            blockedInverterCount: readiness.blockedInverterCount,
            passedControls: readiness.passedControls,
            totalControls: readiness.totalControls,
          },
          certificates: publicCerts,
          jwksUrl: '/.well-known/jwks.json',
        });
        return;
      }

      // Public offline certificate verification helper
      if (method === 'POST' && pathname === '/api/v1/certificates/verify') {
        const body = await readJsonBody(req);
        const result = verifyCertificateToken(body.token, state);
        sendJson(res, 200, result);
        return;
      }

      // Everything under /api/v1/* below requires API Key authentication
      if (!pathname.startsWith('/api/v1/')) {
        sendJson(res, 404, { error: { code: 'NOT_FOUND', message: `Route not found: ${method} ${pathname}` } });
        return;
      }

      const user = authenticateRequest(req, state);

      // SSE Stream
      if (method === 'GET' && pathname === '/api/v1/events/stream') {
        requirePermission(user, 'overview:read');
        sse.subscribe(req, res);
        return;
      }

      // Overview
      if (method === 'GET' && pathname === '/api/v1/overview') {
        requirePermission(user, 'overview:read');
        const plantReadiness = state.plants.map((p) => computePlantReadiness(state, p.id));
        const totalAcMw = state.plants.reduce((acc, p) => acc + Number(p.acCapacityMw || 0), 0);
        const totalBlockedAssets = plantReadiness.reduce((acc, r) => acc + r.blockedInverterCount, 0);
        const openIncidents = state.incidents.filter((i) => i.status !== 'CLOSED').length;
        const activeKey = ensureSigningKeys(state);
        sendJson(res, 200, {
          service: 'SolarSecForge',
          version: '1.0.0',
          actor: { id: user.id, name: user.name, role: user.role },
          governance: state.governance,
          metrics: {
            plantCount: state.plants.length,
            totalAcMw,
            inverterAssetCount: state.inverters.length,
            blockedAssetCount: totalBlockedAssets,
            pkiEndpointCount: state.pkiEndpoints.length,
            openIncidentCount: openIncidents,
            certificateCount: state.certificates.length,
            vaultDocumentCount: state.vaultDocuments.filter((d) => !d.shredded).length,
            activeSigningKid: activeKey.kid,
          },
          plantReadiness,
        });
        return;
      }

      // Validators endpoint (EIA, NERC NCR, ENTSO-E EIC Mod-37, IEEE 2030.5 LFDI/SFDI, SunSpec Models)
      if (method === 'POST' && pathname === '/api/v1/validators/solar-ids') {
        requirePermission(user, 'plants:read');
        const body = await readJsonBody(req);
        const result = {};
        if (body.eiaPlantCode !== undefined) result.eiaPlantCode = validateEiaPlantCode(body.eiaPlantCode);
        if (body.nercNcrId !== undefined) result.nercNcrId = validateNercNcrId(body.nercNcrId);
        if (body.entsoeEicCode !== undefined) result.entsoeEicCode = validateEntsoeEicCode(body.entsoeEicCode);
        if (body.lfdi !== undefined) {
          const lfdiRes = validateLfdi(body.lfdi);
          result.lfdi = lfdiRes;
          if (lfdiRes.valid) {
            result.derivedSfdi = deriveSfdiFromLfdi(lfdiRes.hex);
          }
        }
        if (body.sfdi !== undefined) {
          result.sfdi = validateSfdi(body.sfdi, body.lfdi || null);
        }
        if (body.sunspecModels !== undefined) {
          result.sunspecModels = validateSunSpecModels(body.sunspecModels);
        }
        sendJson(res, 200, result);
        return;
      }

      // Plants CRUD & Readiness / Audit Regression / Certification
      if (method === 'GET' && pathname === '/api/v1/plants') {
        requirePermission(user, 'plants:read');
        sendJson(res, 200, { plants: state.plants });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/plants') {
        requirePermission(user, 'plants:write');
        const body = await readJsonBody(req);
        if (!body.name || !body.eiaPlantCode) {
          const err = new Error('name and eiaPlantCode are required');
          err.status = 400;
          err.code = 'MISSING_REQUIRED_FIELDS';
          throw err;
        }
        const eiaCheck = validateEiaPlantCode(body.eiaPlantCode);
        if (!eiaCheck.valid) {
          const err = new Error(eiaCheck.error);
          err.status = 400;
          err.code = 'INVALID_EIA_CODE';
          throw err;
        }
        let ncrNormalized = null;
        if (body.nercNcrId) {
          const ncrCheck = validateNercNcrId(body.nercNcrId);
          if (!ncrCheck.valid) {
            const err = new Error(ncrCheck.error);
            err.status = 400;
            err.code = 'INVALID_NERC_NCR';
            throw err;
          }
          ncrNormalized = ncrCheck.normalized;
        }
        let eicNormalized = null;
        if (body.entsoeEicCode) {
          const eicCheck = validateEntsoeEicCode(body.entsoeEicCode);
          if (!eicCheck.valid) {
            const err = new Error(eicCheck.error);
            err.status = 400;
            err.code = 'INVALID_ENTSOE_EIC';
            throw err;
          }
          eicNormalized = eicCheck.normalized;
        }
        const plant = {
          id: randomId('plt'),
          name: String(body.name).slice(0, 140),
          operator: String(body.operator || 'Independent Power Producer').slice(0, 140),
          jurisdiction: String(body.jurisdiction || 'US_NERC').toUpperCase(),
          architectureType: String(body.architectureType || 'UTILITY_CENTRAL_INVERTER_PV').toUpperCase(),
          isDerAggregator: Boolean(body.isDerAggregator),
          ieee2030_5Enabled: Boolean(body.ieee2030_5Enabled),
          eiaPlantCode: eiaCheck.normalized,
          nercNcrId: ncrNormalized,
          entsoeEicCode: eicNormalized,
          acCapacityMw: Number(body.acCapacityMw || 50),
          dcCapacityMw: Number(body.dcCapacityMw || Number(body.acCapacityMw || 50) * 1.25),
          aggregateVppMw: Number(body.aggregateVppMw || body.acCapacityMw || 50),
          interconnectionKv: Number(body.interconnectionKv || 115),
          balancingAuthority: String(body.balancingAuthority || 'ISO').slice(0, 80),
          createdBy: user.id,
          createdAt: new Date().toISOString(),
        };
        plant.scope = classifySolarRegulatoryScope(plant);
        state.plants.push(plant);
        state.controls.push(...createDefaultControls(plant.id));

        appendAuditEvent(state, {
          actor: user.id,
          role: user.role,
          action: 'plant.created',
          targetId: plant.id,
          details: { eiaPlantCode: plant.eiaPlantCode, criticalityTier: plant.scope.criticalityTier },
        });
        persistAndNotify('plant.created', { plantId: plant.id, name: plant.name });
        sendJson(res, 201, { plant });
        return;
      }

      const readinessMatch = /^\/api\/v1\/plants\/([^/]+)\/readiness$/.exec(pathname);
      if (method === 'GET' && readinessMatch) {
        requirePermission(user, 'plants:read');
        const readiness = computePlantReadiness(state, readinessMatch[1]);
        if (!readiness) {
          sendJson(res, 404, { error: { code: 'PLANT_NOT_FOUND', message: 'Plant not found' } });
          return;
        }
        sendJson(res, 200, readiness);
        return;
      }

      const regressionMatch = /^\/api\/v1\/plants\/([^/]+)\/audit-regression$/.exec(pathname);
      if (method === 'POST' && regressionMatch) {
        requirePermission(user, 'audits:write');
        const result = runAuditRegressionGate(state, regressionMatch[1]);
        appendAuditEvent(state, {
          actor: user.id,
          role: user.role,
          action: 'audit.regression_evaluated',
          targetId: regressionMatch[1],
          details: { gateStatus: result.gateStatus, regressionCount: result.regressions.length },
        });
        persistAndNotify('audit.regression', { plantId: regressionMatch[1], gateStatus: result.gateStatus });
        sendJson(res, 200, result);
        return;
      }

      const certifyPlantMatch = /^\/api\/v1\/plants\/([^/]+)\/certify$/.exec(pathname);
      if (method === 'POST' && certifyPlantMatch) {
        requirePermission(user, 'plants:certify');
        const body = await readJsonBody(req);
        const esig = requireTwoFactorEsig(user, body);
        const plantId = certifyPlantMatch[1];
        const plant = state.plants.find((p) => p.id === plantId);
        if (!plant) {
          sendJson(res, 404, { error: { code: 'PLANT_NOT_FOUND', message: 'Plant not found' } });
          return;
        }
        const gate = runAuditRegressionGate(state, plantId);
        if (gate.gateStatus !== 'PASS') {
          sendJson(res, 409, {
            error: {
              code: 'CERTIFICATION_BLOCKED_BY_REGRESSION',
              message: `Cannot certify plant while audit regression gate is FAIL: ${gate.regressions.join('; ')}`,
            },
            gate,
          });
          return;
        }
        const certType = body.certType === 'PVPA1' ? 'PVPA1' : 'PVSC1';
        const cert = issueTypedCertificate(state, certType, {
          plantId: plant.id,
          subjectId: plant.id,
          eiaPlantCode: plant.eiaPlantCode,
          nercNcrId: plant.nercNcrId,
          entsoeEicCode: plant.entsoeEicCode,
          overallScore: gate.readiness.overallScore,
          approvedBy: esig,
          summary: body.summary || `${plant.name} ${certType} Compliance Attestation`,
        });
        appendAuditEvent(state, {
          actor: user.id,
          role: user.role,
          action: 'certificate.issued',
          targetId: cert.id,
          details: { certType, plantId: plant.id, kid: cert.kid },
        });
        persistAndNotify('certificate.issued', { certId: cert.id, certType, plantId });
        sendJson(res, 201, { certificate: cert, gate });
        return;
      }

      // Inverters / PPC / Fleet Gateway OT Isolation Gate
      if (method === 'GET' && pathname === '/api/v1/inverters') {
        requirePermission(user, 'inverters:read');
        const plantId = parsedUrl.searchParams.get('plantId');
        const items = state.inverters.filter((i) => !plantId || i.plantId === plantId);
        sendJson(res, 200, { inverters: items });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/inverters') {
        requirePermission(user, 'inverters:write');
        const body = await readJsonBody(req);
        const plant = state.plants.find((p) => p.id === body.plantId);
        if (!plant) {
          sendJson(res, 404, { error: { code: 'PLANT_NOT_FOUND', message: 'Target plantId not found' } });
          return;
        }
        const asset = {
          id: randomId('inv'),
          plantId: plant.id,
          name: String(body.name || 'Inverter/PPC Unit').slice(0, 140),
          assetType: String(body.assetType || 'CENTRAL_INVERTER_SKID').toUpperCase(),
          oemVendor: String(body.oemVendor || 'Unknown OEM').slice(0, 100),
          firmwareVersion: String(body.firmwareVersion || 'v1.0.0').slice(0, 60),
          sunspecModels: Array.isArray(body.sunspecModels) ? body.sunspecModels.map(Number) : [1, 103, 701],
          hasUndocumentedCellularModem: Boolean(body.hasUndocumentedCellularModem),
          directVendorCloudCellularEnabled: Boolean(body.directVendorCloudCellularEnabled),
          publicInternetExposed: Boolean(body.publicInternetExposed),
          dnp3OrIec104TripEnabled: Boolean(body.dnp3OrIec104TripEnabled),
          dnp3SaV5OrIec62351Enabled: Boolean(body.dnp3SaV5OrIec62351Enabled),
          tls13MtlsEnforced: Boolean(body.tls13MtlsEnforced),
          ieee2030_5Enabled: Boolean(body.ieee2030_5Enabled),
          lfdi: body.lfdi || null,
          sfdi: body.sfdi || null,
          tlsCipherSuite: body.tlsCipherSuite || null,
          certExpiresAt: body.certExpiresAt || null,
          certRevoked: Boolean(body.certRevoked),
          singleCredentialBlastRadiusMw: Number(body.singleCredentialBlastRadiusMw || 10),
          dualControlRampRateInterlock: Boolean(body.dualControlRampRateInterlock),
          corporateVlanWritable: Boolean(body.corporateVlanWritable),
          rideThroughSettingsRemoteWritable: Boolean(body.rideThroughSettingsRemoteWritable),
          physicalLocalLockoutSwitch: Boolean(body.physicalLocalLockoutSwitch),
          ul2941Certified: Boolean(body.ul2941Certified),
          unidirectionalTelemetryDiode: Boolean(body.unidirectionalTelemetryDiode),
          createdBy: user.id,
          createdAt: new Date().toISOString(),
        };
        asset.lastGateResult = evaluateInverterOtGate(asset);
        state.inverters.push(asset);

        appendAuditEvent(state, {
          actor: user.id,
          role: user.role,
          action: 'inverter.registered',
          targetId: asset.id,
          details: { plantId: plant.id, decision: asset.lastGateResult.decision, hardBlocks: asset.lastGateResult.hardBlocks.map((h) => h.code) },
        });
        persistAndNotify('inverter.gate_evaluated', {
          inverterId: asset.id,
          plantId: plant.id,
          decision: asset.lastGateResult.decision,
        });
        sendJson(res, 201, { inverter: asset, gate: asset.lastGateResult });
        return;
      }

      const invEvalMatch = /^\/api\/v1\/inverters\/([^/]+)\/evaluate$/.exec(pathname);
      if (method === 'POST' && invEvalMatch) {
        requirePermission(user, 'inverters:write');
        const body = await readJsonBody(req);
        const asset = state.inverters.find((i) => i.id === invEvalMatch[1]);
        if (!asset) {
          sendJson(res, 404, { error: { code: 'INVERTER_NOT_FOUND', message: 'Inverter/PPC asset not found' } });
          return;
        }
        // Allow patching security posture fields before re-evaluation
        const patchable = [
          'hasUndocumentedCellularModem',
          'directVendorCloudCellularEnabled',
          'publicInternetExposed',
          'dnp3OrIec104TripEnabled',
          'dnp3SaV5OrIec62351Enabled',
          'tls13MtlsEnforced',
          'ieee2030_5Enabled',
          'lfdi',
          'sfdi',
          'tlsCipherSuite',
          'certExpiresAt',
          'certRevoked',
          'singleCredentialBlastRadiusMw',
          'dualControlRampRateInterlock',
          'corporateVlanWritable',
          'rideThroughSettingsRemoteWritable',
          'physicalLocalLockoutSwitch',
          'ul2941Certified',
          'unidirectionalTelemetryDiode',
        ];
        for (const key of patchable) {
          if (body[key] !== undefined) asset[key] = body[key];
        }
        const gate = evaluateInverterOtGate(asset);
        asset.lastGateResult = gate;

        let certificate = null;
        if (body.issueCertificate && gate.decision === 'ALLOW') {
          requirePermission(user, 'inverters:approve');
          certificate = issueTypedCertificate(state, 'PVIG1', {
            plantId: asset.plantId,
            subjectId: asset.id,
            assetName: asset.name,
            decision: gate.decision,
            riskScore: gate.riskScore,
            summary: `PVIG1 OT Isolation Gate ALLOW for ${asset.name}`,
          });
        }
        appendAuditEvent(state, {
          actor: user.id,
          role: user.role,
          action: 'inverter.gate_evaluated',
          targetId: asset.id,
          details: { decision: gate.decision, hardBlocks: gate.hardBlocks.map((h) => h.code), certified: Boolean(certificate) },
        });
        persistAndNotify('inverter.gate_evaluated', { inverterId: asset.id, decision: gate.decision });
        sendJson(res, 200, { inverter: asset, gate, certificate });
        return;
      }

      // IEEE 2030.5 / SunSpec CSIP PKI Endpoints & Certification
      if (method === 'GET' && pathname === '/api/v1/pki/endpoints') {
        requirePermission(user, 'pki:read');
        const plantId = parsedUrl.searchParams.get('plantId');
        const endpoints = state.pkiEndpoints.filter((e) => !plantId || e.plantId === plantId);
        sendJson(res, 200, { endpoints });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/pki/endpoints') {
        requirePermission(user, 'pki:write');
        const body = await readJsonBody(req);
        const plant = state.plants.find((p) => p.id === body.plantId);
        if (!plant) {
          sendJson(res, 404, { error: { code: 'PLANT_NOT_FOUND', message: 'Plant not found' } });
          return;
        }
        const lfdiCheck = validateLfdi(body.lfdi);
        if (!lfdiCheck.valid) {
          sendJson(res, 400, { error: { code: 'INVALID_LFDI', message: lfdiCheck.error } });
          return;
        }
        const derived = deriveSfdiFromLfdi(lfdiCheck.hex);
        const sfdiToUse = body.sfdi || derived.formatted;
        const sfdiCheck = validateSfdi(sfdiToUse, lfdiCheck.hex);
        if (!sfdiCheck.valid) {
          sendJson(res, 400, { error: { code: 'INVALID_SFDI', message: sfdiCheck.error, expectedSfdi: derived.formatted } });
          return;
        }
        const ep = {
          id: randomId('pki'),
          plantId: plant.id,
          deviceName: String(body.deviceName || 'IEEE 2030.5 DER Client').slice(0, 120),
          lfdi: lfdiCheck.hex,
          sfdi: sfdiCheck.normalized,
          tlsCipherSuite: String(body.tlsCipherSuite || 'TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8'),
          certIssuer: String(body.certIssuer || 'SunSpec Alliance Root CA v2').slice(0, 120),
          certExpiresAt: body.certExpiresAt || new Date(Date.now() + 365 * 86400 * 1000).toISOString(),
          controlledCapacityMw: Number(body.controlledCapacityMw || 10),
          revoked: Boolean(body.revoked),
          createdBy: user.id,
          createdAt: new Date().toISOString(),
        };
        state.pkiEndpoints.push(ep);
        const metrics = evaluatePkiAndFleetMetrics(
          plant,
          state.pkiEndpoints.filter((e) => e.plantId === plant.id)
        );
        appendAuditEvent(state, {
          actor: user.id,
          role: user.role,
          action: 'pki.endpoint_registered',
          targetId: ep.id,
          details: { plantId: plant.id, sfdi: ep.sfdi },
        });
        persistAndNotify('pki.endpoint_registered', { endpointId: ep.id, plantId: plant.id });
        sendJson(res, 201, { endpoint: ep, pkiMetrics: metrics });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/pki/certify') {
        requirePermission(user, 'pki:certify');
        const body = await readJsonBody(req);
        const plant = state.plants.find((p) => p.id === body.plantId);
        if (!plant) {
          sendJson(res, 404, { error: { code: 'PLANT_NOT_FOUND', message: 'Plant not found' } });
          return;
        }
        const metrics = evaluatePkiAndFleetMetrics(
          plant,
          state.pkiEndpoints.filter((e) => e.plantId === plant.id)
        );
        if (metrics.expiredCerts > 0 || metrics.sfdiMismatches > 0 || metrics.weakCiphers > 0) {
          sendJson(res, 409, {
            error: { code: 'PKI_NON_COMPLIANT', message: 'Cannot issue PVPK1 attestation while PKI endpoints have errors' },
            pkiMetrics: metrics,
          });
          return;
        }
        const cert = issueTypedCertificate(state, 'PVPK1', {
          plantId: plant.id,
          subjectId: plant.id,
          validEndpoints: metrics.validEndpoints,
          compliancePct: metrics.compliancePct,
          maxSingleCredentialMw: metrics.maxSingleCredentialMw,
          summary: `PVPK1 IEEE 2030.5 CSIP PKI Attestation for ${plant.name}`,
        });
        persistAndNotify('certificate.issued', { certId: cert.id, certType: 'PVPK1', plantId: plant.id });
        sendJson(res, 201, { certificate: cert, pkiMetrics: metrics });
        return;
      }

      // Signed Inverter Firmware & Grid-Code OTA Gate + Dual-Control Approval
      if (method === 'GET' && pathname === '/api/v1/firmware/ota') {
        requirePermission(user, 'firmware:read');
        sendJson(res, 200, {
          emergencyGridFreeze: Boolean(state.governance.emergencyGridFreeze),
          packages: state.firmwarePackages,
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/firmware/ota') {
        requirePermission(user, 'firmware:write');
        const body = await readJsonBody(req);
        const plant = state.plants.find((p) => p.id === body.plantId);
        if (!plant) {
          sendJson(res, 404, { error: { code: 'PLANT_NOT_FOUND', message: 'Plant not found' } });
          return;
        }
        const pkg = {
          id: randomId('ota'),
          plantId: plant.id,
          inverterModel: String(body.inverterModel || 'Generic Solar Inverter').slice(0, 120),
          version: String(body.version || 'v1.0.0').slice(0, 60),
          signatureAlgorithm: body.signatureAlgorithm || '',
          sha256Digest: body.sha256Digest || '',
          sbomFormat: body.sbomFormat || '',
          sbomSha256: body.sbomSha256 || '',
          unmitigatedCisaKevCount: Number(body.unmitigatedCisaKevCount || 0),
          unmitigatedCriticalCveCount: Number(body.unmitigatedCriticalCveCount || 0),
          hilRideThroughPassed: Boolean(body.hilRideThroughPassed),
          canaryInverterPct: Number(body.canaryInverterPct || 0),
          currentPlantOutputPct: Number(body.currentPlantOutputPct || 0),
          isoGridAlertLevel: String(body.isoGridAlertLevel || 'NORMAL').toUpperCase(),
          rollbackImageVerified: Boolean(body.rollbackImageVerified),
          submittedBy: user.id,
          status: 'EVALUATED',
          createdAt: new Date().toISOString(),
        };
        const gate = evaluateFirmwareOtaGate(pkg, {
          emergencyGridFreeze: Boolean(state.governance.emergencyGridFreeze),
        });
        pkg.gateResult = gate;
        pkg.status = gate.decision === 'ALLOW' ? 'PENDING_APPROVAL' : 'BLOCKED';
        state.firmwarePackages.unshift(pkg);

        appendAuditEvent(state, {
          actor: user.id,
          role: user.role,
          action: 'firmware.ota_submitted',
          targetId: pkg.id,
          details: { plantId: plant.id, decision: gate.decision, blockers: gate.blockers.map((b) => b.code) },
        });
        persistAndNotify('firmware.ota_evaluated', { packageId: pkg.id, decision: gate.decision });
        sendJson(res, 201, { package: pkg, gate });
        return;
      }

      const otaApproveMatch = /^\/api\/v1\/firmware\/ota\/([^/]+)\/approve$/.exec(pathname);
      if (method === 'POST' && otaApproveMatch) {
        requirePermission(user, 'firmware:approve');
        const body = await readJsonBody(req);
        const pkg = state.firmwarePackages.find((p) => p.id === otaApproveMatch[1]);
        if (!pkg) {
          sendJson(res, 404, { error: { code: 'OTA_NOT_FOUND', message: 'Firmware package not found' } });
          return;
        }
        // Re-evaluate live against global emergency freeze before approving
        const liveGate = evaluateFirmwareOtaGate(pkg, {
          emergencyGridFreeze: Boolean(state.governance.emergencyGridFreeze),
        });
        pkg.gateResult = liveGate;
        if (liveGate.decision !== 'ALLOW') {
          pkg.status = 'BLOCKED';
          store.save();
          sendJson(res, 409, {
            error: { code: 'OTA_GATE_BLOCKED', message: 'Cannot approve blocked firmware OTA package' },
            gate: liveGate,
          });
          return;
        }
        const esig = requireTwoFactorEsig(user, body, pkg.submittedBy);
        pkg.status = 'APPROVED';
        pkg.approvedBy = esig;
        const cert = issueTypedCertificate(state, 'PVFW1', {
          plantId: pkg.plantId,
          subjectId: pkg.id,
          inverterModel: pkg.inverterModel,
          version: pkg.version,
          sha256Digest: pkg.sha256Digest,
          sbomSha256: pkg.sbomSha256,
          canaryInverterPct: pkg.canaryInverterPct,
          approvedBy: esig,
          summary: `PVFW1 Signed Inverter Firmware OTA Sign-Off (${pkg.inverterModel} ${pkg.version})`,
        });
        pkg.certificateId = cert.id;

        appendAuditEvent(state, {
          actor: user.id,
          role: user.role,
          action: 'firmware.ota_approved',
          targetId: pkg.id,
          details: { certId: cert.id, submittedBy: pkg.submittedBy },
        });
        persistAndNotify('firmware.ota_approved', { packageId: pkg.id, certId: cert.id });
        sendJson(res, 200, { package: pkg, certificate: cert });
        return;
      }

      // Global Emergency Grid Freeze Kill-Switch
      if (method === 'POST' && pathname === '/api/v1/governance/freeze') {
        requirePermission(user, 'governance:freeze');
        const body = await readJsonBody(req);
        state.governance.emergencyGridFreeze = Boolean(body.active);
        state.governance.freezeReason = body.reason ? String(body.reason).slice(0, 200) : null;
        state.governance.freezeUpdatedBy = user.id;
        state.governance.freezeUpdatedAt = new Date().toISOString();
        appendAuditEvent(state, {
          actor: user.id,
          role: user.role,
          action: 'governance.emergency_grid_freeze',
          targetId: 'global',
          details: { active: state.governance.emergencyGridFreeze, reason: state.governance.freezeReason },
        });
        persistAndNotify('governance.freeze', state.governance);
        sendJson(res, 200, { governance: state.governance });
        return;
      }

      // Grid-Impact Cyber Incidents (1h TSO / 4h DOE OE-417 / 24h EU NCCS / 72h CSIRT + BigInt Exposure)
      if (method === 'GET' && pathname === '/api/v1/incidents') {
        requirePermission(user, 'incidents:read');
        sendJson(res, 200, { incidents: state.incidents });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/incidents') {
        requirePermission(user, 'incidents:write');
        const body = await readJsonBody(req);
        const plant = state.plants.find((p) => p.id === body.plantId);
        if (!plant) {
          sendJson(res, 404, { error: { code: 'PLANT_NOT_FOUND', message: 'Plant not found' } });
          return;
        }
        const detectedAt = body.detectedAt || new Date().toISOString();
        const inc = {
          id: randomId('inc'),
          plantId: plant.id,
          title: String(body.title || 'Solar OT Grid-Impact Cyber Incident').slice(0, 160),
          severity: String(body.severity || 'CRITICAL').toUpperCase(),
          vector: String(body.vector || 'INVERTER_COMMS_COMPROMISE').slice(0, 80),
          curtailedCapacityMw: Number(body.curtailedCapacityMw || 0),
          outageDurationHours: Number(body.outageDurationHours || 0),
          ppaRateUsdPerMwh: Number(body.ppaRateUsdPerMwh || 55),
          ppaLiquidatedDamagesUsdPerMwh: Number(body.ppaLiquidatedDamagesUsdPerMwh || 35),
          imbalancePenaltyUsdPerMwh: Number(body.imbalancePenaltyUsdPerMwh || 25),
          nercViolationDays: Number(body.nercViolationDays || 0),
          euNis2Applicable: body.euNis2Applicable !== undefined ? Boolean(body.euNis2Applicable) : Boolean(plant.scope.euNis2Essential),
          globalAnnualTurnoverEur: Number(body.globalAnnualTurnoverEur || 0),
          detectedAt,
          tsoNotifiedAt: body.tsoNotifiedAt || null,
          status: 'OPEN',
          reportedBy: user.id,
          createdAt: new Date().toISOString(),
        };
        inc.exposure = computeSolarIncidentExposure(inc);
        state.incidents.unshift(inc);

        appendAuditEvent(state, {
          actor: user.id,
          role: user.role,
          action: 'incident.opened',
          targetId: inc.id,
          details: {
            plantId: plant.id,
            unservedMwh: inc.exposure.unservedMwh,
            totalUsdExposureFormatted: inc.exposure.totalUsdExposureFormatted,
          },
        });
        persistAndNotify('incident.opened', { incidentId: inc.id, plantId: plant.id, severity: inc.severity });
        sendJson(res, 201, { incident: inc });
        return;
      }

      const incCertMatch = /^\/api\/v1\/incidents\/([^/]+)\/certify$/.exec(pathname);
      if (method === 'POST' && incCertMatch) {
        requirePermission(user, 'incidents:close');
        const body = await readJsonBody(req);
        const inc = state.incidents.find((i) => i.id === incCertMatch[1]);
        if (!inc) {
          sendJson(res, 404, { error: { code: 'INCIDENT_NOT_FOUND', message: 'Incident not found' } });
          return;
        }
        if (body.closeIncident) inc.status = 'CLOSED';
        if (body.tsoNotifiedAt) inc.tsoNotifiedAt = body.tsoNotifiedAt;
        const cert = issueTypedCertificate(state, 'PVIN1', {
          plantId: inc.plantId,
          subjectId: inc.id,
          title: inc.title,
          unservedMwh: inc.exposure.unservedMwh,
          totalUsdExposureFormatted: inc.exposure.totalUsdExposureFormatted,
          euNis2ReserveCeilingFormatted: inc.exposure.euNis2ReserveCeilingFormatted,
          statutoryDeadlines: inc.exposure.statutoryDeadlines,
          summary: `PVIN1 Grid-Impact Cyber Incident Dossier (${inc.id})`,
        });
        inc.certificateId = cert.id;
        persistAndNotify('incident.certified', { incidentId: inc.id, certId: cert.id });
        sendJson(res, 201, { incident: inc, certificate: cert });
        return;
      }

      // 18-Control Compliance Catalog
      if (method === 'GET' && pathname === '/api/v1/controls') {
        requirePermission(user, 'controls:read');
        const plantId = parsedUrl.searchParams.get('plantId');
        const controls = state.controls.filter((c) => !plantId || c.plantId === plantId);
        sendJson(res, 200, { controls });
        return;
      }

      const ctrlPatchMatch = /^\/api\/v1\/controls\/([^/]+)\/([^/]+)$/.exec(pathname);
      if (method === 'PATCH' && ctrlPatchMatch) {
        requirePermission(user, 'controls:write');
        const body = await readJsonBody(req);
        const ctrl = state.controls.find((c) => c.plantId === ctrlPatchMatch[1] && c.id === ctrlPatchMatch[2]);
        if (!ctrl) {
          sendJson(res, 404, { error: { code: 'CONTROL_NOT_FOUND', message: 'Control not found' } });
          return;
        }
        if (body.status) ctrl.status = String(body.status).toUpperCase();
        if (body.owner) ctrl.owner = String(body.owner).slice(0, 100);
        if (body.evidenceRef) ctrl.evidenceRef = String(body.evidenceRef).slice(0, 120);
        if (body.notes !== undefined) ctrl.notes = String(body.notes).slice(0, 400);
        ctrl.lastReviewedAt = new Date().toISOString();

        appendAuditEvent(state, {
          actor: user.id,
          role: user.role,
          action: 'control.updated',
          targetId: `${ctrl.plantId}:${ctrl.id}`,
          details: { status: ctrl.status },
        });
        persistAndNotify('control.updated', { plantId: ctrl.plantId, controlId: ctrl.id, status: ctrl.status });
        sendJson(res, 200, { control: ctrl });
        return;
      }

      // Compensating Control Waivers (Hard-blocks non-waivable PV-01..PV-04)
      if (method === 'GET' && pathname === '/api/v1/waivers') {
        requirePermission(user, 'waivers:read');
        sendJson(res, 200, { waivers: state.waivers });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/waivers') {
        requirePermission(user, 'waivers:write');
        const body = await readJsonBody(req);
        if (NON_WAIVABLE_CONTROLS.has(body.controlId)) {
          sendJson(res, 409, {
            error: {
              code: 'NON_WAIVABLE_SAFETY_INVARIANT',
              message: `Control ${body.controlId} is a non-waivable grid safety/cyber invariant and cannot be waived.`,
            },
          });
          return;
        }
        const waiver = {
          id: randomId('wav'),
          plantId: body.plantId,
          controlId: body.controlId,
          justification: String(body.justification || '').slice(0, 500),
          compensatingControl: String(body.compensatingControl || '').slice(0, 500),
          expiresAt: body.expiresAt || new Date(Date.now() + 90 * 86400 * 1000).toISOString(),
          requestedBy: user.id,
          status: 'PENDING_APPROVAL',
          createdAt: new Date().toISOString(),
        };
        state.waivers.unshift(waiver);
        appendAuditEvent(state, {
          actor: user.id,
          role: user.role,
          action: 'waiver.requested',
          targetId: waiver.id,
          details: { plantId: waiver.plantId, controlId: waiver.controlId },
        });
        persistAndNotify('waiver.requested', { waiverId: waiver.id, controlId: waiver.controlId });
        sendJson(res, 201, { waiver });
        return;
      }

      const wavApproveMatch = /^\/api\/v1\/waivers\/([^/]+)\/approve$/.exec(pathname);
      if (method === 'POST' && wavApproveMatch) {
        requirePermission(user, 'waivers:approve');
        const body = await readJsonBody(req);
        const waiver = state.waivers.find((w) => w.id === wavApproveMatch[1]);
        if (!waiver) {
          sendJson(res, 404, { error: { code: 'WAIVER_NOT_FOUND', message: 'Waiver not found' } });
          return;
        }
        const esig = requireTwoFactorEsig(user, body, waiver.requestedBy);
        waiver.status = 'APPROVED';
        waiver.approvedBy = esig;
        const cert = issueTypedCertificate(state, 'PVWV1', {
          plantId: waiver.plantId,
          subjectId: waiver.id,
          controlId: waiver.controlId,
          expiresAt: waiver.expiresAt,
          approvedBy: esig,
          summary: `PVWV1 Compensating Control Waiver (${waiver.controlId})`,
        });
        waiver.certificateId = cert.id;
        persistAndNotify('waiver.approved', { waiverId: waiver.id, certId: cert.id });
        sendJson(res, 200, { waiver, certificate: cert });
        return;
      }

      // Inverter / PPC OEM Supply-Chain Vendors (NERC CIP-013 / EU NCCS)
      if (method === 'GET' && pathname === '/api/v1/vendors') {
        requirePermission(user, 'vendors:read');
        sendJson(res, 200, { vendors: state.vendors });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/vendors') {
        requirePermission(user, 'vendors:write');
        const body = await readJsonBody(req);
        const vendor = {
          id: randomId('vnd'),
          plantId: body.plantId || (state.plants[0] && state.plants[0].id),
          name: String(body.name || 'Inverter OEM Vendor').slice(0, 140),
          country: String(body.country || 'US').toUpperCase(),
          hardwareCategory: String(body.hardwareCategory || 'STRING_INVERTER').toUpperCase(),
          ul2941Listed: Boolean(body.ul2941Listed),
          sbomSupplied: Boolean(body.sbomSupplied),
          cellularModemAttestationSigned: Boolean(body.cellularModemAttestationSigned),
          riskTier: body.ul2941Listed && body.sbomSupplied && body.cellularModemAttestationSigned ? 'LOW' : 'HIGH',
          status: body.ul2941Listed && body.cellularModemAttestationSigned ? 'APPROVED' : 'REVIEW_REQUIRED',
          createdBy: user.id,
          createdAt: new Date().toISOString(),
        };
        state.vendors.unshift(vendor);
        let certificate = null;
        if (body.issueCertificate && vendor.status === 'APPROVED') {
          requirePermission(user, 'vendors:approve');
          certificate = issueTypedCertificate(state, 'PVVN1', {
            plantId: vendor.plantId,
            subjectId: vendor.id,
            vendorName: vendor.name,
            ul2941Listed: vendor.ul2941Listed,
            cellularModemAttestationSigned: vendor.cellularModemAttestationSigned,
            summary: `PVVN1 Inverter/PPC OEM Supply-Chain Vetting (${vendor.name})`,
          });
        }
        persistAndNotify('vendor.registered', { vendorId: vendor.id, riskTier: vendor.riskTier });
        sendJson(res, 201, { vendor, certificate });
        return;
      }

      // Automated Radar Sweep
      if (method === 'POST' && pathname === '/api/v1/radar/sweep') {
        requirePermission(user, 'radar:run');
        const sweep = runRadarSweep(state);
        appendAuditEvent(state, {
          actor: user.id,
          role: user.role,
          action: 'radar.swept',
          targetId: 'fleet',
          details: { alertCount: sweep.alertCount, criticalCount: sweep.criticalCount },
        });
        persistAndNotify('radar.swept', { alertCount: sweep.alertCount, criticalCount: sweep.criticalCount });
        sendJson(res, 200, sweep);
        return;
      }

      // 10-Year AES-256-GCM Evidence Vault with Live-Metadata AAD, KEK Rotation, Legal Hold & 2FA Shred
      if (method === 'GET' && pathname === '/api/v1/vault/documents') {
        requirePermission(user, 'vault:read');
        sendJson(res, 200, {
          documents: state.vaultDocuments.map(sanitizeVaultMeta),
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/vault/documents') {
        requirePermission(user, 'vault:write');
        const body = await readJsonBody(req);
        if (!body.title || body.content === undefined) {
          sendJson(res, 400, { error: { code: 'INVALID_VAULT_PAYLOAD', message: 'title and content are required' } });
          return;
        }
        const meta = storeVaultDocument(state, body, user);
        persistAndNotify('vault.stored', { docId: meta.id, plantId: meta.plantId });
        sendJson(res, 201, { document: meta });
        return;
      }

      const vaultDecryptMatch = /^\/api\/v1\/vault\/documents\/([^/]+)\/decrypt$/.exec(pathname);
      if (method === 'POST' && vaultDecryptMatch) {
        requirePermission(user, 'vault:decrypt');
        const decrypted = decryptVaultDocument(state, vaultDecryptMatch[1], user);
        store.save();
        sendJson(res, 200, decrypted);
        return;
      }

      const vaultHoldMatch = /^\/api\/v1\/vault\/documents\/([^/]+)\/legal-hold$/.exec(pathname);
      if (method === 'POST' && vaultHoldMatch) {
        requirePermission(user, 'vault:hold');
        const body = await readJsonBody(req);
        const meta = setVaultLegalHold(state, vaultHoldMatch[1], Boolean(body.legalHold), user);
        persistAndNotify('vault.legal_hold', { docId: meta.id, legalHold: meta.legalHold });
        sendJson(res, 200, { document: meta });
        return;
      }

      const vaultShredMatch = /^\/api\/v1\/vault\/documents\/([^/]+)\/shred$/.exec(pathname);
      if (method === 'POST' && vaultShredMatch) {
        requirePermission(user, 'vault:shred');
        const body = await readJsonBody(req);
        const doc = state.vaultDocuments.find((d) => d.id === vaultShredMatch[1]);
        if (!doc) {
          sendJson(res, 404, { error: { code: 'VAULT_DOC_NOT_FOUND', message: 'Vault document not found' } });
          return;
        }
        const esigReceipt = requireTwoFactorEsig(user, body, doc.createdBy);
        const meta = shredVaultDocument(state, doc.id, { reason: body.reason, esigReceipt }, user);
        persistAndNotify('vault.shredded', { docId: meta.id });
        sendJson(res, 200, { document: meta });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/vault/rotate-kek') {
        requirePermission(user, 'vault:rotate');
        const result = rotateVaultKek(state, user);
        persistAndNotify('vault.kek_rotated', result);
        sendJson(res, 200, result);
        return;
      }

      // Certificates & Ed25519 Key Rotation
      if (method === 'GET' && pathname === '/api/v1/certificates') {
        requirePermission(user, 'plants:read');
        sendJson(res, 200, { certificates: state.certificates });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/keys/rotate') {
        requirePermission(user, 'keys:rotate');
        const result = rotateSigningKey(state, user.id);
        persistAndNotify('keys.rotated', { kid: result.kid });
        sendJson(res, 200, result);
        return;
      }

      // Portal Token Administration
      if (method === 'GET' && pathname === '/api/v1/portal/tokens') {
        requirePermission(user, 'portal:admin');
        sendJson(res, 200, {
          tokens: state.portalTokens.map((t) => ({
            jti: t.jti,
            plantId: t.plantId,
            audience: t.audience,
            label: t.label,
            pinRequired: t.pinRequired,
            createdAt: t.createdAt,
            expiresAt: t.expiresAt,
            revoked: t.revoked,
            revokedAt: t.revokedAt,
          })),
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/portal/tokens') {
        requirePermission(user, 'portal:admin');
        const body = await readJsonBody(req);
        const plant = state.plants.find((p) => p.id === body.plantId);
        if (!plant) {
          sendJson(res, 404, { error: { code: 'PLANT_NOT_FOUND', message: 'Plant not found' } });
          return;
        }
        const issued = createPortalToken(state, {
          plantId: plant.id,
          audience: body.audience || 'UTILITY_TSO_REGULATOR',
          label: body.label || `${plant.name} Utility Portal`,
          pin: body.pin || null,
          ttlHours: body.ttlHours || 72,
          createdBy: user.id,
        });
        appendAuditEvent(state, {
          actor: user.id,
          role: user.role,
          action: 'portal.token_minted',
          targetId: issued.jti,
          details: { plantId: plant.id, audience: issued.audience, pinRequired: issued.pinRequired },
        });
        store.save();
        sendJson(res, 201, { portalToken: issued });
        return;
      }

      const revokePortalMatch = /^\/api\/v1\/portal\/tokens\/([^/]+)\/revoke$/.exec(pathname);
      if (method === 'POST' && revokePortalMatch) {
        requirePermission(user, 'portal:admin');
        const rec = state.portalTokens.find((t) => t.jti === revokePortalMatch[1]);
        if (!rec) {
          sendJson(res, 404, { error: { code: 'PORTAL_TOKEN_NOT_FOUND', message: 'Portal token JTI not found' } });
          return;
        }
        rec.revoked = true;
        rec.revokedAt = new Date().toISOString();
        appendAuditEvent(state, {
          actor: user.id,
          role: user.role,
          action: 'portal.token_revoked',
          targetId: rec.jti,
          details: { plantId: rec.plantId },
        });
        store.save();
        sendJson(res, 200, { jti: rec.jti, revoked: true, revokedAt: rec.revokedAt });
        return;
      }

      // SSRF-Hardened Webhooks
      if (method === 'GET' && pathname === '/api/v1/webhooks') {
        requirePermission(user, 'webhooks:read');
        sendJson(res, 200, {
          webhooks: state.webhooks.map(sanitizeWebhook),
          recentDeliveries: state.webhookDeliveries.slice(0, 30),
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/webhooks') {
        requirePermission(user, 'webhooks:write');
        const body = await readJsonBody(req);
        const allowLoopbackForTest = Boolean(options.allowLoopbackWebhooksForTest && body.allowLoopbackForTest);
        const created = createWebhook(
          state,
          { name: body.name, url: body.url, events: body.events, allowLoopbackForTest },
          user
        );
        store.save();
        sendJson(res, 201, { webhook: created });
        return;
      }

      const whRotateMatch = /^\/api\/v1\/webhooks\/([^/]+)\/rotate-secret$/.exec(pathname);
      if (method === 'POST' && whRotateMatch) {
        requirePermission(user, 'webhooks:write');
        const body = await readJsonBody(req);
        const rotated = rotateWebhookSecret(state, whRotateMatch[1], body, user);
        store.save();
        sendJson(res, 200, { webhook: rotated });
        return;
      }

      const whReplayMatch = /^\/api\/v1\/webhooks\/deliveries\/([^/]+)\/replay$/.exec(pathname);
      if (method === 'POST' && whReplayMatch) {
        requirePermission(user, 'webhooks:write');
        const delivery = await replayDelivery(state, whReplayMatch[1], user);
        store.save();
        sendJson(res, 200, { delivery });
        return;
      }

      // Audit Chain Verification & Log
      if (method === 'GET' && pathname === '/api/v1/audit/verify') {
        requirePermission(user, 'audit:read');
        const verification = verifyAuditChain(state.auditLog);
        sendJson(res, 200, {
          ...verification,
          recentEvents: state.auditLog.slice(-25).reverse(),
        });
        return;
      }

      // Exporters (Printable A4 HTML Dossier w/ SHA-256 CSP hash & OWASP Formula-Neutralized CSVs)
      const dossierMatch = /^\/api\/v1\/exports\/dossier\/([^/]+)\.html$/.exec(pathname);
      if (method === 'GET' && dossierMatch) {
        requirePermission(user, 'exports:read');
        const { html, cspHeader } = buildA4DossierHtml(state, dossierMatch[1]);
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': cspHeader,
          'X-Content-Type-Options': 'nosniff',
          'X-Frame-Options': 'DENY',
          'Referrer-Policy': 'no-referrer',
          'Cache-Control': 'no-store',
        });
        res.end(html);
        return;
      }

      if (method === 'GET' && pathname === '/api/v1/exports/controls.csv') {
        requirePermission(user, 'exports:read');
        const csv = buildControlsCsv(state, parsedUrl.searchParams.get('plantId'));
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="solarsecforge-controls.csv"',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end(csv);
        return;
      }

      if (method === 'GET' && pathname === '/api/v1/exports/inverters.csv') {
        requirePermission(user, 'exports:read');
        const csv = buildInverterGateCsv(state, parsedUrl.searchParams.get('plantId'));
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="solarsecforge-inverters.csv"',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end(csv);
        return;
      }

      if (method === 'GET' && pathname === '/api/v1/exports/incidents.csv') {
        requirePermission(user, 'exports:read');
        const csv = buildIncidentsCsv(state, parsedUrl.searchParams.get('plantId'));
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="solarsecforge-incidents.csv"',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end(csv);
        return;
      }

      sendJson(res, 404, { error: { code: 'NOT_FOUND', message: `Endpoint not found: ${method} ${pathname}` } });
    } catch (err) {
      sendError(res, err);
    }
  });

  return {
    server,
    state,
    store,
    sse,
    start() {
      return new Promise((resolve) => {
        server.listen(port, '127.0.0.1', () => {
          const addr = server.address();
          resolve({ port: addr.port, host: '127.0.0.1' });
        });
      });
    },
    stop() {
      sse.closeAll();
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

if (require.main === module) {
  const instance = createServer();
  instance.start().then(({ host, port }) => {
    process.stdout.write(`SolarSecForge v1.0.0 listening on http://${host}:${port}\n`);
  });
}

module.exports = { createServer };
