import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

import { DroneSecStore } from './store.js';
import { SseHub } from './sse-hub.js';
import {
  hasPermission,
  assertNoPrototypePollution,
  safeEqual,
  verifyTotpCode,
  generateEd25519KeyRecord,
  exportPublicJwks,
  issueEd25519Certificate,
  verifyEd25519Certificate,
  CERT_PREFIXES,
  hashPin,
  verifyPin,
  buildSecurityHeaders,
  SlidingWindowRateLimiter,
} from './security.js';
import {
  validateCta2063Serial,
  validateFaaRegistration,
  validateEasaOperatorId,
  validateIcao24Hex,
  validateFccId,
  classifyFleetScope,
  evaluatePreFlightGate,
  evaluateFirmwareOta,
  analyzeTelemetryStream,
  calculateIncidentClocksAndExposure,
  evaluateMissionCorridor,
  COVERED_FOREIGN_COUNTRIES,
  COVERED_FOREIGN_ENTITIES,
} from './dronesec-engine.js';
import {
  evaluateWaiverRequest,
  evaluateAuditRegressionGate,
} from './compliance-engine.js';
import {
  createVaultRecord,
  decryptVaultRecord,
  setVaultLegalHold,
  rotateVaultKek,
  shredVaultRecord,
  sanitizeVaultRecordForList,
} from './vault-engine.js';
import {
  registerWebhook,
  rotateWebhookSecret,
  redactWebhook,
  dispatchWebhookEvent,
} from './webhook-engine.js';
import { exportDatasetCsv, renderA4DossierHtml } from './exporters.js';
import { buildOpenApiSpec } from './openapi.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '../public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

const MAX_BODY_BYTES = 1_048_576; // 1 MiB

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    ...buildSecurityHeaders(),
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        const err = new Error('Request payload exceeds 1 MiB limit');
        err.statusCode = 413;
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
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') {
          reject(err);
          return;
        }
        const parseErr = new Error('Malformed JSON request body');
        parseErr.statusCode = 400;
        parseErr.code = 'INVALID_JSON';
        reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, fileName, { allowFraming = false, corsWidget = false } = {}) {
  const fullPath = path.join(PUBLIC_DIR, fileName);
  if (!fs.existsSync(fullPath)) {
    sendJson(res, 404, { error: 'Static asset not found' });
    return;
  }
  const ext = path.extname(fileName).toLowerCase();
  const content = fs.readFileSync(fullPath);
  const headers = {
    ...buildSecurityHeaders({ allowFraming }),
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'Cache-Control': 'no-cache',
  };
  if (corsWidget) {
    headers['Access-Control-Allow-Origin'] = '*';
    headers['Cross-Origin-Resource-Policy'] = 'cross-origin';
  }
  res.writeHead(200, headers);
  res.end(content);
}

export function createDroneSecServer(options = {}) {
  const apiKey = options.apiKey || process.env.DSF_API_KEY || 'dsf-demo-key-2026';
  const storePath = options.storePath === undefined
    ? (process.env.DSF_STORE_PATH || null)
    : options.storePath;
  const store = new DroneSecStore(storePath);
  const sseHub = new SseHub();
  const rateLimiter = new SlidingWindowRateLimiter({
    windowMs: options.rateWindowMs || 60_000,
    maxRequests: options.rateMaxRequests || 1000,
  });

  function authenticate(req, permission) {
    const providedKey =
      req.headers['x-api-key'] ||
      (String(req.headers.authorization || '').startsWith('Bearer ')
        ? String(req.headers.authorization).slice(7).trim()
        : '');
    if (!safeEqual(providedKey, apiKey)) {
      const err = new Error('Unauthorized: invalid or missing API key');
      err.statusCode = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    const role = String(req.headers['x-role'] || 'ADMIN').toUpperCase();
    const actor = String(req.headers['x-actor'] || role);
    if (permission && !hasPermission(role, permission)) {
      const err = new Error(`Forbidden: role ${role} lacks permission '${permission}'`);
      err.statusCode = 403;
      err.code = 'FORBIDDEN_ROLE';
      throw err;
    }
    return { role, actor };
  }

  function requireTotp(body) {
    const code = body?.totp_code ?? body?.totpCode;
    if (!verifyTotpCode(store.state.governance.totpSecret, code)) {
      const err = new Error('Dual-Control 2FA TOTP verification failed (provide valid 6-digit totp_code)');
      err.statusCode = 401;
      err.code = 'INVALID_TOTP';
      throw err;
    }
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();
    const clientIp = req.socket?.remoteAddress || 'unknown';

    const rl = rateLimiter.check(`${clientIp}:${pathname.startsWith('/api/') ? 'api' : 'web'}`);
    if (!rl.allowed) {
      sendJson(res, 429, { error: 'Rate limit exceeded', code: 'RATE_LIMITED' });
      return;
    }

    try {
      /* ==================== Public Static & Discovery Routes ==================== */
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        serveStaticFile(res, 'index.html');
        return;
      }
      if (method === 'GET' && pathname === '/styles.css') {
        serveStaticFile(res, 'styles.css');
        return;
      }
      if (method === 'GET' && pathname === '/app.js') {
        serveStaticFile(res, 'app.js');
        return;
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        serveStaticFile(res, 'portal.html', { allowFraming: true });
        return;
      }
      if (method === 'GET' && pathname === '/portal.js') {
        serveStaticFile(res, 'portal.js');
        return;
      }
      if (method === 'GET' && pathname === '/widget.js') {
        serveStaticFile(res, 'widget.js', { corsWidget: true });
        return;
      }
      if (method === 'GET' && (pathname === '/health' || pathname === '/api/v1/health')) {
        sendJson(res, 200, {
          status: 'OK',
          service: 'DroneSecForge',
          version: '1.1.0',
          globalFreezeActive: store.state.governance.globalFreezeActive,
          fleets: store.state.fleets.length,
          missions: (store.state.missions || []).length,
          uptimeSec: Math.round(process.uptime()),
          timestamp: new Date().toISOString(),
        });
        return;
      }
      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        sendJson(res, 200, exportPublicJwks(store.state.signingKeys), {
          'Access-Control-Allow-Origin': '*',
          'Cross-Origin-Resource-Policy': 'cross-origin',
        });
        return;
      }
      if (method === 'GET' && pathname === '/api/v1/openapi.json') {
        sendJson(res, 200, buildOpenApiSpec(req.headers.host));
        return;
      }
      if (method === 'GET' && pathname === '/api/v1/badge') {
        const readiness = evaluateAuditRegressionGate(store.state);
        sendJson(res, 200, {
          service: 'DroneSecForge',
          complianceScorePct: readiness.complianceScorePct,
          readyForCertification: readiness.readyForCertification,
          globalFreezeActive: store.state.governance.globalFreezeActive,
          fleetsMonitored: store.state.fleets.length,
          controlsPassed: readiness.controlsPassedOrWaived,
          totalControls: readiness.totalControls,
          certificatesIssued: store.state.certificates.length,
          verifiedAt: new Date().toISOString(),
        }, {
          'Access-Control-Allow-Origin': '*',
          'Cross-Origin-Resource-Policy': 'cross-origin',
        });
        return;
      }
      if (method === 'POST' && pathname === '/api/v1/portal/access') {
        const body = await readJsonBody(req);
        const token = String(body.token || '').trim();
        const pin = String(body.pin || '').trim();
        const verified = verifyEd25519Certificate(token, store.state.signingKeys);
        if (!verified.valid || verified.prefix !== CERT_PREFIXES.PORTAL_TOKEN) {
          sendJson(res, 401, { error: verified.error || 'Invalid portal token', code: 'PORTAL_TOKEN_INVALID' });
          return;
        }
        const jti = verified.payload.jti;
        const revokedSet = new Set([...(store.state.revokedPortalJtis || []), ...(store.state.revokedCertJtis || [])]);
        if (revokedSet.has(jti)) {
          sendJson(res, 401, { error: 'Portal token has been revoked', code: 'PORTAL_TOKEN_REVOKED' });
          return;
        }
        const session = store.state.portalSessions.find((s) => s.jti === jti);
        if (!session || session.revoked || new Date(session.expiresAt).getTime() <= Date.now() || !verifyPin(pin, session.pinHash)) {
          sendJson(res, 401, { error: 'Invalid portal PIN or session revoked', code: 'PORTAL_PIN_INVALID' });
          return;
        }
        const fleet = store.state.fleets.find((f) => f.id === session.fleetId);
        const latestGate = store.state.gateEvaluations.find((g) => g.fleetId === session.fleetId) || null;
        const readiness = evaluateAuditRegressionGate(store.state, session.fleetId);
        const certs = store.state.certificates
          .filter((c) => c.payload?.fleetId === session.fleetId || (c.prefix === CERT_PREFIXES.AUDIT_PACK && c.payload?.fleetId === 'ALL_FLEETS'))
          .map((c) => ({ prefix: c.prefix, kid: c.kid, jti: c.jti, issuedAt: c.issuedAt, certificate: c.certificate }));
        // Zero-Leakage: never expose vault ciphertexts, KEKs, webhook secrets, TOTP secrets, or other fleets!
        sendJson(res, 200, {
          portalId: session.id,
          auditorOrg: session.auditorOrg,
          fleet: fleet ? {
            id: fleet.id,
            name: fleet.name,
            operator_name: fleet.operator_name,
            faa_registration: fleet.faa_registration,
            easa_operator_id: fleet.easa_operator_id,
            cta2063_serial: fleet.cta2063_serial,
            scope: fleet.scope,
          } : null,
          latestPreFlightGate: latestGate ? {
            id: latestGate.id,
            verdict: latestGate.verdict,
            passed: latestGate.passed,
            hardBlockCount: latestGate.hardBlockCount,
            evaluatedAt: latestGate.evaluatedAt,
          } : null,
          readiness,
          certificates: certs,
          jwksUrl: '/.well-known/jwks.json',
        });
        return;
      }

      /* ==================== Authenticated API Routes ==================== */
      if (method === 'GET' && pathname === '/api/v1/stream') {
        authenticate(req, 'overview:read');
        sseHub.subscribe(req, res);
        return;
      }

      if (method === 'GET' && pathname === '/api/v1/overview') {
        authenticate(req, 'overview:read');
        const readiness = evaluateAuditRegressionGate(store.state);
        const auditStatus = store.verifyAuditChain();
        sendJson(res, 200, {
          service: 'DroneSecForge',
          version: '1.1.0',
          governance: {
            globalFreezeActive: store.state.governance.globalFreezeActive,
            freezeReason: store.state.governance.freezeReason,
            freezeActivatedAt: store.state.governance.freezeActivatedAt,
          },
          kpis: {
            fleets: store.state.fleets.length,
            totalAircraft: store.state.fleets.reduce((sum, f) => sum + Number(f.aircraft_count || 0), 0),
            missionsAuthorized: (store.state.missions || []).filter((m) => m.passed).length,
            complianceScorePct: readiness.complianceScorePct,
            readyForCertification: readiness.readyForCertification,
            gateEvaluations: store.state.gateEvaluations.length,
            firmwareReleases: store.state.firmwareReleases.length,
            openIncidents: store.state.incidents.filter((i) => i.status !== 'CLOSED').length,
            vaultRecords: store.state.vaultRecords.length,
            certificatesIssued: store.state.certificates.length,
            revokedCertificates: (store.state.revokedCertJtis || []).length + (store.state.revokedPortalJtis || []).length,
            auditChainValid: auditStatus.valid,
          },
          readiness,
          auditStatus,
        });
        return;
      }

      /* -------------------- Validators & SORA 2.5 Calculator -------------------- */
      if (method === 'POST' && pathname === '/api/v1/validators/check') {
        authenticate(req, 'fleets:read');
        const body = await readJsonBody(req);
        const results = {};
        if (body.cta2063_serial !== undefined) results.cta2063_serial = validateCta2063Serial(body.cta2063_serial);
        if (body.faa_registration !== undefined) results.faa_registration = validateFaaRegistration(body.faa_registration);
        if (body.easa_operator_id !== undefined) results.easa_operator_id = validateEasaOperatorId(body.easa_operator_id);
        if (body.icao24_hex !== undefined) results.icao24_hex = validateIcao24Hex(body.icao24_hex);
        if (body.fcc_id !== undefined) results.fcc_id = validateFccId(body.fcc_id);
        const allValid = Object.values(results).length > 0 && Object.values(results).every((r) => r.valid);
        sendJson(res, 200, { allValid, results });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/sora/classify') {
        authenticate(req, 'fleets:read');
        const body = await readJsonBody(req);
        sendJson(res, 200, classifyFleetScope(body));
        return;
      }

      /* -------------------- Fleets -------------------- */
      if (method === 'GET' && pathname === '/api/v1/fleets') {
        authenticate(req, 'fleets:read');
        sendJson(res, 200, { fleets: store.state.fleets });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/fleets') {
        const { actor } = authenticate(req, 'fleets:write');
        const body = await readJsonBody(req);
        if (!body.name) {
          sendJson(res, 400, { error: 'Fleet name is required' });
          return;
        }
        const validationErrors = [];
        if (body.cta2063_serial) {
          const r = validateCta2063Serial(body.cta2063_serial);
          if (!r.valid) validationErrors.push(r.error);
        }
        if (body.faa_registration) {
          const r = validateFaaRegistration(body.faa_registration);
          if (!r.valid) validationErrors.push(r.error);
        }
        if (body.easa_operator_id) {
          const r = validateEasaOperatorId(body.easa_operator_id);
          if (!r.valid) validationErrors.push(r.error);
        }
        if (body.icao24_hex) {
          const r = validateIcao24Hex(body.icao24_hex);
          if (!r.valid) validationErrors.push(r.error);
        }
        if (body.fcc_id) {
          const r = validateFccId(body.fcc_id);
          if (!r.valid) validationErrors.push(r.error);
        }
        if (validationErrors.length > 0) {
          sendJson(res, 400, { error: 'Domain identifier validation failed', details: validationErrors });
          return;
        }
        const fleet = {
          id: body.id || `fleet-${crypto.randomBytes(4).toString('hex')}`,
          name: String(body.name).slice(0, 160),
          operator_name: String(body.operator_name || 'Commercial UAS Operator').slice(0, 160),
          jurisdictions: Array.isArray(body.jurisdictions) ? body.jurisdictions : ['US'],
          faa_registration: body.faa_registration || null,
          easa_operator_id: body.easa_operator_id || null,
          cta2063_serial: body.cta2063_serial || null,
          icao24_hex: body.icao24_hex || null,
          fcc_id: body.fcc_id || null,
          ops_mode: body.ops_mode || 'BVLOS',
          mtow_kg: Number(body.mtow_kg || 10),
          characteristic_dim_m: Number(body.characteristic_dim_m || 1.5),
          population_density: body.population_density || 'SPARSELY_POPULATED',
          air_risk_class: body.air_risk_class || 'ARC-b',
          ground_mitigation_credit: Number(body.ground_mitigation_credit || 0),
          aircraft_count: Number(body.aircraft_count || 1),
          unit_value_usd: Number(body.unit_value_usd || 30000),
          daily_revenue_per_aircraft_usd: Number(body.daily_revenue_per_aircraft_usd || 1200),
          federal_funded_or_critical_infra: Boolean(body.federal_funded_or_critical_infra),
          ndaa_asda_mandated: Boolean(body.ndaa_asda_mandated),
          commercial_package_delivery: Boolean(body.commercial_package_delivery),
          uspace_airspace: Boolean(body.uspace_airspace),
          critical_infra_sector: Boolean(body.critical_infra_sector),
          createdAt: new Date().toISOString(),
        };
        fleet.scope = classifyFleetScope(fleet);
        store.state.fleets.push(fleet);
        store.appendAudit('FLEET_REGISTERED', actor, { fleetId: fleet.id, sail: fleet.scope.sailLevel });
        sseHub.broadcast('fleet.registered', { fleetId: fleet.id, sail: fleet.scope.sailLevel });
        sendJson(res, 201, { fleet });
        return;
      }

      const certifyFleetMatch = /^\/api\/v1\/fleets\/([^/]+)\/certify$/.exec(pathname);
      if (method === 'POST' && certifyFleetMatch) {
        const { actor } = authenticate(req, 'fleets:certify');
        const fleet = store.state.fleets.find((f) => f.id === certifyFleetMatch[1]);
        if (!fleet) {
          sendJson(res, 404, { error: 'Fleet not found' });
          return;
        }
        const cert = issueEd25519Certificate(
          CERT_PREFIXES.FLEET_SCOPE,
          {
            fleetId: fleet.id,
            fleetName: fleet.name,
            faaRegistration: fleet.faa_registration,
            easaOperatorId: fleet.easa_operator_id,
            cta2063Serial: fleet.cta2063_serial,
            sailLevel: fleet.scope.sailLevel,
            applicableRegimes: fleet.scope.applicableRegimes,
          },
          store.getActiveSigningKey(),
        );
        store.state.certificates.unshift(cert);
        store.appendAudit('FLEET_SCOPE_CERTIFIED', actor, { fleetId: fleet.id, jti: cert.jti });
        sendJson(res, 201, { certificate: cert });
        return;
      }

      /* -------------------- Mission Corridor & NFZ Geofence Authorization -------------------- */
      if (method === 'GET' && pathname === '/api/v1/missions') {
        authenticate(req, 'missions:read');
        sendJson(res, 200, { missions: store.state.missions || [] });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/missions/authorize') {
        const { actor } = authenticate(req, 'missions:write');
        const body = await readJsonBody(req);
        if (store.state.governance.globalFreezeActive) {
          sendJson(res, 451, {
            verdict: 'GROUNDED_GLOBAL_FREEZE',
            passed: false,
            code: 'GLOBAL_FLEET_FREEZE_451',
            error: `Global Fleet Grounding Kill-Switch is active: ${store.state.governance.freezeReason}`,
          });
          return;
        }
        const evaluation = evaluateMissionCorridor(body, {
          nfzZones: Array.isArray(body.custom_nfz_zones) ? body.custom_nfz_zones : undefined,
        });
        const mission = {
          id: body.id || `msn-${crypto.randomBytes(5).toString('hex')}`,
          fleetId: body.fleetId || 'fleet-us-grid-01',
          name: String(body.name || 'BVLOS Flight Corridor').slice(0, 160),
          laanc_auth_code: body.laanc_auth_code || null,
          ussp_corridor_id: body.ussp_corridor_id || null,
          ...evaluation,
          createdAt: new Date().toISOString(),
        };
        let cert = null;
        if (evaluation.passed) {
          cert = issueEd25519Certificate(
            CERT_PREFIXES.FLIGHT_PLAN,
            {
              missionId: mission.id,
              fleetId: mission.fleetId,
              verdict: mission.verdict,
              totalRouteDistanceKm: evaluation.metrics.totalRouteDistanceKm,
              maxPlannedAltM: evaluation.metrics.maxPlannedAltM,
            },
            store.getActiveSigningKey(),
          );
          mission.certificateJti = cert.jti;
          store.state.certificates.unshift(cert);
        }
        if (!Array.isArray(store.state.missions)) store.state.missions = [];
        store.state.missions.unshift(mission);
        store.appendAudit('MISSION_CORRIDOR_EVALUATED', actor, {
          missionId: mission.id,
          fleetId: mission.fleetId,
          verdict: mission.verdict,
          hardBlockCount: mission.hardBlockCount,
        });
        sseHub.broadcast('mission.evaluated', { missionId: mission.id, fleetId: mission.fleetId, verdict: mission.verdict });
        sendJson(res, evaluation.passed ? 201 : 423, { mission, certificate: cert });
        return;
      }

      /* -------------------- 5-Hard-Block Pre-Flight & NDAA Gate -------------------- */
      if (method === 'GET' && pathname === '/api/v1/gates') {
        authenticate(req, 'gates:read');
        sendJson(res, 200, { evaluations: store.state.gateEvaluations });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/gates/evaluate') {
        const { actor } = authenticate(req, 'gates:write');
        const body = await readJsonBody(req);
        if (store.state.governance.globalFreezeActive) {
          sendJson(res, 451, {
            verdict: 'GROUNDED_GLOBAL_FREEZE',
            passed: false,
            code: 'GLOBAL_FLEET_FREEZE_451',
            error: `Global Fleet Grounding Kill-Switch is active: ${store.state.governance.freezeReason}`,
          });
          return;
        }
        const fleet = store.state.fleets.find((f) => f.id === body.fleetId) || null;
        const result = evaluatePreFlightGate(body, fleet ? fleet.scope : null);
        const record = {
          id: `gate-${crypto.randomBytes(5).toString('hex')}`,
          fleetId: fleet ? fleet.id : (body.fleetId || 'ad-hoc'),
          ...result,
        };
        let cert = null;
        if (result.passed) {
          cert = issueEd25519Certificate(
            CERT_PREFIXES.PREFLIGHT_GATE,
            {
              gateId: record.id,
              fleetId: record.fleetId,
              verdict: record.verdict,
              checksPassed: record.checks.length,
            },
            store.getActiveSigningKey(),
          );
          record.certificateJti = cert.jti;
          store.state.certificates.unshift(cert);
        }
        store.state.gateEvaluations.unshift(record);
        store.appendAudit('PREFLIGHT_GATE_EVALUATED', actor, {
          gateId: record.id,
          fleetId: record.fleetId,
          verdict: record.verdict,
          hardBlockCount: record.hardBlockCount,
        });
        sseHub.broadcast('gate.evaluated', { gateId: record.id, fleetId: record.fleetId, verdict: record.verdict });
        await dispatchWebhookEvent(store.state, result.passed ? 'gate.cleared' : 'gate.hard_blocked', record, { dryRun: true });
        sendJson(res, result.passed ? 200 : 423, { evaluation: record, certificate: cert });
        return;
      }

      /* -------------------- Signed Firmware OTA Gate -------------------- */
      if (method === 'GET' && pathname === '/api/v1/firmware') {
        authenticate(req, 'firmware:read');
        sendJson(res, 200, { releases: store.state.firmwareReleases });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/firmware/evaluate') {
        const { actor } = authenticate(req, 'firmware:approve');
        const body = await readJsonBody(req);
        const evaluation = evaluateFirmwareOta(body, {
          globalFreezeActive: store.state.governance.globalFreezeActive,
        });
        if (evaluation.httpStatus === 451) {
          sendJson(res, 451, { evaluation, code: 'GLOBAL_FREEZE_451' });
          return;
        }
        if (evaluation.passed) {
          requireTotp(body);
        }
        const release = {
          id: body.id || `fw-${crypto.randomBytes(4).toString('hex')}`,
          fleetId: body.fleetId || 'fleet-us-grid-01',
          version: String(body.version || '1.0.0'),
          target_subsystem: String(body.target_subsystem || 'FLIGHT_CONTROLLER').toUpperCase(),
          signature_alg: String(body.signature_alg || '').toUpperCase(),
          sha256_digest: String(body.sha256_digest || ''),
          signature_verified: Boolean(body.signature_verified),
          sbom_format: String(body.sbom_format || ''),
          cisa_kev_count: Number(body.cisa_kev_count ?? 0),
          critical_cve_count: Number(body.critical_cve_count ?? 0),
          hitl_passed: Boolean(body.hitl_passed),
          hitl_fts_latency_ms: Number(body.hitl_fts_latency_ms ?? 0),
          canary_pct: Number(body.canary_pct ?? 0),
          aircraft_state: String(body.aircraft_state || ''),
          props_removed_or_interlocked: Boolean(body.props_removed_or_interlocked),
          active_bvlos_missions: Number(body.active_bvlos_missions ?? 0),
          test_cage_verified: Boolean(body.test_cage_verified),
          status: evaluation.passed ? 'APPROVED' : 'REJECTED',
          evaluation,
          createdAt: new Date().toISOString(),
        };
        let cert = null;
        if (evaluation.passed) {
          cert = issueEd25519Certificate(
            CERT_PREFIXES.FIRMWARE_OTA,
            {
              releaseId: release.id,
              fleetId: release.fleetId,
              version: release.version,
              sha256Digest: release.sha256_digest,
              canaryPct: release.canary_pct,
              hitlFtsLatencyMs: release.hitl_fts_latency_ms,
            },
            store.getActiveSigningKey(),
          );
          release.certificateJti = cert.jti;
          store.state.certificates.unshift(cert);
        }
        store.state.firmwareReleases.unshift(release);
        store.appendAudit('FIRMWARE_OTA_EVALUATED', actor, {
          releaseId: release.id,
          verdict: evaluation.verdict,
          version: release.version,
        });
        sseHub.broadcast('firmware.evaluated', { releaseId: release.id, verdict: evaluation.verdict });
        sendJson(res, evaluation.passed ? 201 : 422, { release, evaluation, certificate: cert });
        return;
      }

      /* -------------------- Telemetry Anti-Spoofing & C2 Physics -------------------- */
      if (method === 'GET' && pathname === '/api/v1/telemetry') {
        authenticate(req, 'telemetry:read');
        sendJson(res, 200, { analyses: store.state.telemetryAnalyses });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/telemetry/analyze') {
        const { actor } = authenticate(req, 'telemetry:write');
        const body = await readJsonBody(req);
        const analysis = analyzeTelemetryStream(body.frames || [], {
          vMaxMps: body.vMaxMps,
          windMarginMps: body.windMarginMps,
          altDivergenceLimitM: body.altDivergenceLimitM,
          minBatteryReservePct: body.minBatteryReservePct,
        });
        const record = {
          id: `tel-${crypto.randomBytes(5).toString('hex')}`,
          fleetId: body.fleetId || 'fleet-us-grid-01',
          aircraftSerial: body.aircraftSerial || null,
          ...analysis,
        };
        const cert = issueEd25519Certificate(
          CERT_PREFIXES.TELEMETRY_AUDIT,
          {
            analysisId: record.id,
            fleetId: record.fleetId,
            status: record.status,
            anomalyCount: record.summary.anomalyCount,
            maxImpliedSpeedMmPerSec: record.summary.maxImpliedSpeedMmPerSec,
          },
          store.getActiveSigningKey(),
        );
        record.certificateJti = cert.jti;
        store.state.certificates.unshift(cert);
        store.state.telemetryAnalyses.unshift(record);
        store.appendAudit('TELEMETRY_ANALYZED', actor, {
          analysisId: record.id,
          status: record.status,
          anomalyCount: record.summary.anomalyCount,
        });
        if (record.status !== 'NOMINAL_CLEAN') {
          sseHub.broadcast('telemetry.alert', { analysisId: record.id, status: record.status, anomalyCount: record.summary.anomalyCount });
        }
        sendJson(res, 200, { analysis: record, certificate: cert });
        return;
      }

      /* -------------------- Incidents & Statutory Clocks -------------------- */
      if (method === 'GET' && pathname === '/api/v1/incidents') {
        authenticate(req, 'incidents:read');
        sendJson(res, 200, { incidents: store.state.incidents });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/incidents') {
        const { actor } = authenticate(req, 'incidents:write');
        const body = await readJsonBody(req);
        if (!body.title) {
          sendJson(res, 400, { error: 'Incident title is required' });
          return;
        }
        const computed = calculateIncidentClocksAndExposure(body);
        const incident = {
          id: `inc-${crypto.randomBytes(5).toString('hex')}`,
          fleetId: body.fleetId || 'fleet-us-grid-01',
          title: String(body.title).slice(0, 200),
          category: String(body.category || 'FLYAWAY_AIRSPACE_INCURSION').toUpperCase(),
          severity: String(body.severity || 'HIGH').toUpperCase(),
          status: 'OPEN',
          ...computed,
          createdAt: new Date().toISOString(),
        };
        const cert = issueEd25519Certificate(
          CERT_PREFIXES.INCIDENT_DOSSIER,
          {
            incidentId: incident.id,
            fleetId: incident.fleetId,
            severity: incident.severity,
            clocks: incident.clocks,
            totalExposureCents: incident.exposureCents.totalExposureCents,
          },
          store.getActiveSigningKey(),
        );
        incident.certificateJti = cert.jti;
        store.state.certificates.unshift(cert);
        store.state.incidents.unshift(incident);
        store.appendAudit('INCIDENT_CREATED', actor, { incidentId: incident.id, severity: incident.severity });
        sseHub.broadcast('incident.created', { incidentId: incident.id, severity: incident.severity });
        sendJson(res, 201, { incident, certificate: cert });
        return;
      }

      const closeIncMatch = /^\/api\/v1\/incidents\/([^/]+)\/close$/.exec(pathname);
      if (method === 'POST' && closeIncMatch) {
        const { actor } = authenticate(req, 'incidents:close');
        const body = await readJsonBody(req);
        const incident = store.state.incidents.find((i) => i.id === closeIncMatch[1]);
        if (!incident) {
          sendJson(res, 404, { error: 'Incident not found' });
          return;
        }
        incident.status = 'CLOSED';
        incident.closedAt = new Date().toISOString();
        incident.resolutionNotes = String(body.resolutionNotes || 'Root cause mitigated and SORA revalidated');
        store.appendAudit('INCIDENT_CLOSED', actor, { incidentId: incident.id });
        sendJson(res, 200, { incident });
        return;
      }

      /* -------------------- Vendors & NDAA/ASDA Attestation -------------------- */
      if (method === 'GET' && pathname === '/api/v1/vendors') {
        authenticate(req, 'vendors:read');
        sendJson(res, 200, { vendors: store.state.vendors });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/vendors') {
        const { actor } = authenticate(req, 'vendors:write');
        const body = await readJsonBody(req);
        const origin = String(body.origin_country || '').toUpperCase();
        const nameUpper = String(body.name || '').toUpperCase();
        const prohibited =
          COVERED_FOREIGN_COUNTRIES.has(origin) ||
          COVERED_FOREIGN_ENTITIES.some((e) => nameUpper.includes(e)) ||
          Boolean(body.fcc_covered_list) ||
          Boolean(body.foreign_telemetry_phone_home);
        const vendor = {
          id: `vnd-${crypto.randomBytes(4).toString('hex')}`,
          name: String(body.name || 'Avionics Supplier').slice(0, 140),
          category: String(body.category || 'FLIGHT_CONTROLLER').toUpperCase(),
          origin_country: origin || 'US',
          blue_uas_cleared: Boolean(body.blue_uas_cleared) && !prohibited,
          fcc_covered_list: Boolean(body.fcc_covered_list),
          foreign_telemetry_phone_home: Boolean(body.foreign_telemetry_phone_home),
          sbom_verified: Boolean(body.sbom_verified),
          status: prohibited ? 'PROHIBITED_NDAA_ASDA' : 'APPROVED',
          verifiedAt: new Date().toISOString(),
        };
        store.state.vendors.push(vendor);
        store.appendAudit('VENDOR_SCREENED', actor, { vendorId: vendor.id, status: vendor.status });
        sendJson(res, 201, { vendor });
        return;
      }

      const attestVendorMatch = /^\/api\/v1\/vendors\/([^/]+)\/attest$/.exec(pathname);
      if (method === 'POST' && attestVendorMatch) {
        const { actor } = authenticate(req, 'vendors:approve');
        const vendor = store.state.vendors.find((v) => v.id === attestVendorMatch[1]);
        if (!vendor) {
          sendJson(res, 404, { error: 'Vendor not found' });
          return;
        }
        if (vendor.status !== 'APPROVED') {
          sendJson(res, 422, { error: 'Cannot issue clean NDAA/ASDA attestation for prohibited vendor', code: 'VENDOR_PROHIBITED' });
          return;
        }
        const cert = issueEd25519Certificate(
          CERT_PREFIXES.NDAA_VENDOR,
          {
            vendorId: vendor.id,
            vendorName: vendor.name,
            category: vendor.category,
            originCountry: vendor.origin_country,
            ndaaAsdaCompliant: true,
          },
          store.getActiveSigningKey(),
        );
        store.state.certificates.unshift(cert);
        store.appendAudit('NDAA_VENDOR_ATTESTED', actor, { vendorId: vendor.id, jti: cert.jti });
        sendJson(res, 201, { vendor, certificate: cert });
        return;
      }

      /* -------------------- 18 Controls & Non-Waivable Invariants -------------------- */
      if (method === 'GET' && pathname === '/api/v1/controls') {
        authenticate(req, 'controls:read');
        sendJson(res, 200, {
          controls: store.state.controls,
          readiness: evaluateAuditRegressionGate(store.state),
        });
        return;
      }

      const ctrlPatchMatch = /^\/api\/v1\/controls\/([^/]+)$/.exec(pathname);
      if (method === 'PATCH' && ctrlPatchMatch) {
        const { actor } = authenticate(req, 'controls:write');
        const body = await readJsonBody(req);
        const ctrl = store.state.controls.find((c) => c.id === ctrlPatchMatch[1].toUpperCase());
        if (!ctrl) {
          sendJson(res, 404, { error: 'Control not found' });
          return;
        }
        if (body.status && ['PASS', 'FAIL', 'IN_PROGRESS'].includes(String(body.status).toUpperCase())) {
          ctrl.status = String(body.status).toUpperCase();
        }
        if (body.notes !== undefined) ctrl.notes = String(body.notes).slice(0, 400);
        if (body.evidenceRef !== undefined) ctrl.evidenceRef = String(body.evidenceRef).slice(0, 120);
        ctrl.lastAssessedAt = new Date().toISOString();
        store.appendAudit('CONTROL_UPDATED', actor, { controlId: ctrl.id, status: ctrl.status });
        sendJson(res, 200, { control: ctrl, readiness: evaluateAuditRegressionGate(store.state) });
        return;
      }

      if (method === 'GET' && pathname === '/api/v1/waivers') {
        authenticate(req, 'waivers:read');
        sendJson(res, 200, { waivers: store.state.waivers });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/waivers') {
        const { actor } = authenticate(req, 'waivers:approve');
        const body = await readJsonBody(req);
        const ctrl = evaluateWaiverRequest(body.controlId); // Throws 403 for UAS-01..UAS-04!
        requireTotp(body);
        const days = Math.min(90, Math.max(1, Number(body.durationDays || 30)));
        const expiresAt = new Date(Date.now() + days * 86_400_000).toISOString();
        const waiver = {
          id: `wav-${crypto.randomBytes(5).toString('hex')}`,
          controlId: ctrl.id,
          reason: String(body.reason || 'Compensating control active during maintenance window').slice(0, 300),
          compensatingControl: String(body.compensatingControl || 'Manual visual observer + isolated test range').slice(0, 300),
          approvedBy: actor,
          status: 'APPROVED',
          createdAt: new Date().toISOString(),
          expiresAt,
        };
        const cert = issueEd25519Certificate(
          CERT_PREFIXES.WAIVER,
          { waiverId: waiver.id, controlId: waiver.controlId, expiresAt },
          store.getActiveSigningKey(),
        );
        waiver.certificateJti = cert.jti;
        store.state.certificates.unshift(cert);
        store.state.waivers.unshift(waiver);
        store.appendAudit('WAIVER_APPROVED', actor, { waiverId: waiver.id, controlId: waiver.controlId });
        sendJson(res, 201, { waiver, certificate: cert });
        return;
      }

      /* -------------------- Governance: Global Freeze Kill-Switch & Audit Pack -------------------- */
      if (method === 'GET' && pathname === '/api/v1/governance/status') {
        authenticate(req, 'overview:read');
        sendJson(res, 200, {
          globalFreezeActive: store.state.governance.globalFreezeActive,
          freezeReason: store.state.governance.freezeReason,
          freezeActivatedAt: store.state.governance.freezeActivatedAt,
          freezeActivatedBy: store.state.governance.freezeActivatedBy,
          readiness: evaluateAuditRegressionGate(store.state),
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/governance/freeze') {
        const { actor } = authenticate(req, 'governance:freeze');
        const body = await readJsonBody(req);
        requireTotp(body);
        const active = Boolean(body.active);
        store.state.governance.globalFreezeActive = active;
        store.state.governance.freezeReason = active ? String(body.reason || 'Emergency Fleet Grounding / OTA Kill-Switch Activated') : null;
        store.state.governance.freezeActivatedAt = active ? new Date().toISOString() : null;
        store.state.governance.freezeActivatedBy = active ? actor : null;
        store.appendAudit(active ? 'GLOBAL_FREEZE_ACTIVATED' : 'GLOBAL_FREEZE_LIFTED', actor, {
          reason: store.state.governance.freezeReason,
        });
        sseHub.broadcast('governance.freeze', { active, reason: store.state.governance.freezeReason });
        sendJson(res, 200, {
          globalFreezeActive: store.state.governance.globalFreezeActive,
          freezeReason: store.state.governance.freezeReason,
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/governance/audit-pack') {
        const { actor } = authenticate(req, 'fleets:certify');
        const body = await readJsonBody(req);
        const readiness = evaluateAuditRegressionGate(store.state, body.fleetId || null);
        if (!readiness.readyForCertification) {
          sendJson(res, 422, {
            error: 'Audit Regression Gate blocked certification',
            code: 'AUDIT_REGRESSION_BLOCKED',
            readiness,
          });
          return;
        }
        const auditStatus = store.verifyAuditChain();
        const cert = issueEd25519Certificate(
          CERT_PREFIXES.AUDIT_PACK,
          {
            fleetId: body.fleetId || 'ALL_FLEETS',
            complianceScorePct: readiness.complianceScorePct,
            controlsPassedOrWaived: readiness.controlsPassedOrWaived,
            totalControls: readiness.totalControls,
            auditChainHeadHash: auditStatus.headHash,
          },
          store.getActiveSigningKey(),
        );
        store.state.certificates.unshift(cert);
        store.appendAudit('AUDIT_PACK_CERTIFIED', actor, { jti: cert.jti, score: readiness.complianceScorePct });
        sendJson(res, 201, { readiness, auditStatus, certificate: cert });
        return;
      }

      /* -------------------- 10-Year AES-256-GCM Evidence Vault -------------------- */
      if (method === 'GET' && pathname === '/api/v1/vault') {
        authenticate(req, 'vault:read');
        sendJson(res, 200, {
          activeKekVersion: store.state.vaultKeks.find((k) => k.status === 'ACTIVE')?.version || 1,
          records: store.state.vaultRecords.map(sanitizeVaultRecordForList),
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/vault') {
        const { actor } = authenticate(req, 'vault:write');
        const body = await readJsonBody(req);
        const rec = createVaultRecord(store.state, { ...body, uploadedBy: actor });
        store.state.vaultRecords.unshift(rec);
        store.appendAudit('VAULT_RECORD_STORED', actor, { id: rec.id, category: rec.category, kekVersion: rec.kekVersion });
        sendJson(res, 201, { record: sanitizeVaultRecordForList(rec) });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/vault/rotate-kek') {
        const { actor } = authenticate(req, 'vault:rotate');
        const result = rotateVaultKek(store.state);
        store.appendAudit('VAULT_KEK_ROTATED', actor, result);
        sendJson(res, 200, result);
        return;
      }

      const vaultDecryptMatch = /^\/api\/v1\/vault\/([^/]+)\/decrypt$/.exec(pathname);
      if (method === 'POST' && vaultDecryptMatch) {
        const { actor } = authenticate(req, 'vault:decrypt');
        const rec = store.state.vaultRecords.find((r) => r.id === vaultDecryptMatch[1]);
        if (!rec) {
          sendJson(res, 404, { error: 'Vault record not found' });
          return;
        }
        const plaintext = decryptVaultRecord(store.state, rec);
        store.appendAudit('VAULT_RECORD_DECRYPTED', actor, { id: rec.id, kekVersion: rec.kekVersion });
        sendJson(res, 200, { id: rec.id, meta: sanitizeVaultRecordForList(rec), plaintext });
        return;
      }

      const vaultHoldMatch = /^\/api\/v1\/vault\/([^/]+)\/legal-hold$/.exec(pathname);
      if (method === 'POST' && vaultHoldMatch) {
        const { actor } = authenticate(req, 'vault:hold');
        const body = await readJsonBody(req);
        const rec = store.state.vaultRecords.find((r) => r.id === vaultHoldMatch[1]);
        if (!rec) {
          sendJson(res, 404, { error: 'Vault record not found' });
          return;
        }
        setVaultLegalHold(store.state, rec, Boolean(body.legalHold), actor);
        store.appendAudit('VAULT_LEGAL_HOLD_UPDATED', actor, { id: rec.id, legalHold: rec.legalHold });
        sendJson(res, 200, { record: sanitizeVaultRecordForList(rec) });
        return;
      }

      const vaultDelMatch = /^\/api\/v1\/vault\/([^/]+)$/.exec(pathname);
      if (method === 'DELETE' && vaultDelMatch) {
        const { actor } = authenticate(req, 'vault:shred');
        const body = await readJsonBody(req);
        requireTotp(body);
        const result = shredVaultRecord(store.state, vaultDelMatch[1], {
          forceExpiredBypass: Boolean(body.forceExpiredBypass),
        });
        store.appendAudit('VAULT_RECORD_SHREDDED', actor, result);
        sendJson(res, 200, result);
        return;
      }

      /* -------------------- Certificates, CRL & Key Rotation -------------------- */
      if (method === 'GET' && pathname === '/api/v1/certificates/crl') {
        const revoked = Array.from(new Set([
          ...(store.state.revokedCertJtis || []),
          ...(store.state.revokedPortalJtis || []),
        ]));
        sendJson(res, 200, {
          service: 'DroneSecForge',
          revokedJtis: revoked,
          count: revoked.length,
          generatedAt: new Date().toISOString(),
        }, {
          'Access-Control-Allow-Origin': '*',
          'Cross-Origin-Resource-Policy': 'cross-origin',
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/v1/certificates') {
        authenticate(req, 'overview:read');
        sendJson(res, 200, { certificates: store.state.certificates });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/certificates/verify') {
        authenticate(req, 'overview:read');
        const body = await readJsonBody(req);
        const verification = verifyEd25519Certificate(body.certificate, store.state.signingKeys);
        if (verification.valid) {
          const jti = verification.payload?.jti;
          const revokedSet = new Set([
            ...(store.state.revokedCertJtis || []),
            ...(store.state.revokedPortalJtis || []),
          ]);
          if (revokedSet.has(jti)) {
            sendJson(res, 200, {
              valid: false,
              revoked: true,
              prefix: verification.prefix,
              header: verification.header,
              payload: verification.payload,
              error: `Certificate JTI ${jti} has been revoked`,
            });
            return;
          }
        }
        sendJson(res, 200, verification);
        return;
      }

      const revokeCertMatch = /^\/api\/v1\/certificates\/([^/]+)\/revoke$/.exec(pathname);
      if (method === 'POST' && revokeCertMatch) {
        const { actor } = authenticate(req, 'certificates:revoke');
        const body = await readJsonBody(req);
        requireTotp(body);
        const jti = decodeURIComponent(revokeCertMatch[1]);
        if (!Array.isArray(store.state.revokedCertJtis)) store.state.revokedCertJtis = [];
        if (!store.state.revokedCertJtis.includes(jti)) {
          store.state.revokedCertJtis.push(jti);
        }
        store.appendAudit('CERTIFICATE_REVOKED', actor, {
          jti,
          reason: String(body.reason || 'Revoked by UAS CISO').slice(0, 240),
        });
        sseHub.broadcast('certificate.revoked', { jti });
        sendJson(res, 200, { revoked: true, jti, revokedAt: new Date().toISOString() });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/keys/rotate') {
        const { actor } = authenticate(req, 'keys:rotate');
        for (const k of store.state.signingKeys) {
          if (k.status === 'ACTIVE') k.status = 'RETIRED';
        }
        const newKey = generateEd25519KeyRecord('dsf-ed25519');
        store.state.signingKeys.push(newKey);
        store.appendAudit('ED25519_KEY_ROTATED', actor, { newKid: newKey.kid });
        sendJson(res, 200, {
          newKid: newKey.kid,
          totalKeys: store.state.signingKeys.length,
          jwks: exportPublicJwks(store.state.signingKeys),
        });
        return;
      }

      /* -------------------- Zero-Leakage Regulator Portal Admin -------------------- */
      if (method === 'GET' && pathname === '/api/v1/portal/sessions') {
        authenticate(req, 'portal:admin');
        sendJson(res, 200, {
          sessions: store.state.portalSessions.map((s) => ({
            id: s.id,
            fleetId: s.fleetId,
            auditorOrg: s.auditorOrg,
            jti: s.jti,
            token: s.token,
            createdAt: s.createdAt,
            expiresAt: s.expiresAt,
            revoked: s.revoked,
          })),
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/portal/sessions') {
        const { actor } = authenticate(req, 'portal:admin');
        const body = await readJsonBody(req);
        const pin = String(body.pin || '').trim();
        if (!/^\d{6,12}$/.test(pin)) {
          sendJson(res, 400, { error: 'Portal PIN must be 6-12 digits' });
          return;
        }
        const fleetId = body.fleetId || store.state.fleets[0]?.id;
        const ttlDays = Math.min(90, Math.max(1, Number(body.ttlDays || 14)));
        const portalId = `portal-${crypto.randomBytes(4).toString('hex')}`;
        const tokenObj = issueEd25519Certificate(
          CERT_PREFIXES.PORTAL_TOKEN,
          {
            portalId,
            fleetId,
            auditorOrg: String(body.auditorOrg || 'External Aviation Regulator / Auditor'),
            scope: ['fleet', 'gate', 'certificates', 'controls_summary'],
            exp: Math.floor(Date.now() / 1000) + ttlDays * 86400,
          },
          store.getActiveSigningKey(),
        );
        const session = {
          id: portalId,
          fleetId,
          auditorOrg: String(body.auditorOrg || 'External Aviation Regulator / Auditor'),
          jti: tokenObj.jti,
          token: tokenObj.certificate,
          pinHash: hashPin(pin),
          createdAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + ttlDays * 86400 * 1000).toISOString(),
          revoked: false,
        };
        store.state.portalSessions.unshift(session);
        store.appendAudit('PORTAL_SESSION_ISSUED', actor, { portalId, fleetId, jti: session.jti });
        sendJson(res, 201, {
          session: {
            id: session.id,
            fleetId: session.fleetId,
            auditorOrg: session.auditorOrg,
            jti: session.jti,
            token: session.token,
            expiresAt: session.expiresAt,
          },
        });
        return;
      }

      const revokePortalMatch = /^\/api\/v1\/portal\/sessions\/([^/]+)\/revoke$/.exec(pathname);
      if (method === 'POST' && revokePortalMatch) {
        const { actor } = authenticate(req, 'portal:admin');
        const session = store.state.portalSessions.find((s) => s.id === revokePortalMatch[1]);
        if (!session) {
          sendJson(res, 404, { error: 'Portal session not found' });
          return;
        }
        session.revoked = true;
        if (!store.state.revokedPortalJtis.includes(session.jti)) {
          store.state.revokedPortalJtis.push(session.jti);
        }
        store.appendAudit('PORTAL_SESSION_REVOKED', actor, { portalId: session.id, jti: session.jti });
        sendJson(res, 200, { revoked: true, portalId: session.id, jti: session.jti });
        return;
      }

      /* -------------------- SSRF-Hardened Dual-Secret Webhooks -------------------- */
      if (method === 'GET' && pathname === '/api/v1/webhooks') {
        authenticate(req, 'webhooks:read');
        sendJson(res, 200, {
          webhooks: store.state.webhooks.map(redactWebhook),
          deliveries: store.state.webhookDeliveries.slice(0, 50),
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/webhooks') {
        const { actor } = authenticate(req, 'webhooks:write');
        const body = await readJsonBody(req);
        const wh = await registerWebhook(store.state, body);
        store.appendAudit('WEBHOOK_REGISTERED', actor, { webhookId: wh.id, url: wh.url });
        // Return redacted webhook + one-time primarySecret creation token
        sendJson(res, 201, {
          webhook: redactWebhook(wh),
          oneTimeSecret: wh.primarySecret,
        });
        return;
      }

      const rotateWhMatch = /^\/api\/v1\/webhooks\/([^/]+)\/rotate-secret$/.exec(pathname);
      if (method === 'POST' && rotateWhMatch) {
        const { actor } = authenticate(req, 'webhooks:write');
        const wh = store.state.webhooks.find((w) => w.id === rotateWhMatch[1]);
        if (!wh) {
          sendJson(res, 404, { error: 'Webhook not found' });
          return;
        }
        rotateWebhookSecret(wh);
        store.appendAudit('WEBHOOK_SECRET_ROTATED', actor, { webhookId: wh.id });
        sendJson(res, 200, {
          webhook: redactWebhook(wh),
          oneTimeNewSecret: wh.primarySecret,
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/webhooks/test') {
        const { actor } = authenticate(req, 'webhooks:write');
        const body = await readJsonBody(req);
        const deliveries = await dispatchWebhookEvent(
          store.state,
          body.eventType || 'test.ping',
          { message: 'DroneSecForge signed test event' },
          { dryRun: true },
        );
        store.appendAudit('WEBHOOK_TEST_DISPATCHED', actor, {
          eventType: body.eventType || 'test.ping',
          deliveryCount: deliveries.length,
        });
        sendJson(res, 200, { deliveries });
        return;
      }

      /* -------------------- Exports (CSV & Printable A4 HTML Dossier) -------------------- */
      const csvMatch = /^\/api\/v1\/exports\/csv\/([^/]+)$/.exec(pathname);
      if (method === 'GET' && csvMatch) {
        authenticate(req, 'exports:read');
        const csv = exportDatasetCsv(store.state, csvMatch[1]);
        res.writeHead(200, {
          ...buildSecurityHeaders(),
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': `attachment; filename="dronesecforge-${csvMatch[1]}.csv"`,
        });
        res.end(csv);
        return;
      }

      if (method === 'GET' && pathname === '/api/v1/exports/dossier') {
        authenticate(req, 'exports:read');
        const fleetId = urlObj.searchParams.get('fleetId');
        const { html, styleHash } = renderA4DossierHtml(store.state, fleetId);
        res.writeHead(200, {
          ...buildSecurityHeaders({ styleHash }),
          'Content-Type': 'text/html; charset=utf-8',
        });
        res.end(html);
        return;
      }

      /* -------------------- Audit Log & Chain Verification -------------------- */
      if (method === 'GET' && pathname === '/api/v1/audit') {
        authenticate(req, 'audit:read');
        sendJson(res, 200, { entries: store.state.auditLog });
        return;
      }

      if (method === 'GET' && pathname === '/api/v1/audit/verify') {
        authenticate(req, 'audit:read');
        sendJson(res, 200, store.verifyAuditChain());
        return;
      }

      sendJson(res, 404, { error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      const status = err.statusCode || 500;
      sendJson(res, status, {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
      });
    }
  });

  server.on('close', () => sseHub.closeAll());

  return {
    server,
    store,
    sseHub,
    apiKey,
    getTotpSecret: () => store.state.governance.totpSecret,
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename)) {
  const port = Number(process.env.PORT || 4186);
  const host = process.env.HOST || '127.0.0.1';
  const instance = createDroneSecServer();
  instance.server.listen(port, host, () => {
    console.log(`[DroneSecForge v1.1.0] Listening on http://${host}:${port}`);
  });
}
