import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DataStore } from './store.js';
import { SseHub } from './sse-hub.js';
import {
  appendAuditChain,
  computeTotp,
  generateEd25519KeyRecord,
  generateId,
  hashPin,
  signCertificate,
  timingSafeEqualStr,
  verifyAuditChain,
  verifyCertificate,
  verifyPin,
  verifyTotp,
} from './security.js';
import {
  classifyLngFacility,
  evaluateCryogenicTelemetry,
  evaluateFirmwareOtaGate,
  evaluateLngIncident,
  evaluateSafetyPlcGate,
  validateEicCode,
  validateFercDocket,
  validateImoNumber,
  validateLngAssetId,
  validatePhmsaLngId,
  validateUscgFacilityId,
} from './lng-engine.js';
import {
  CONTROL_CATALOG,
  NON_WAIVABLE_CONTROL_IDS,
  createInitialControlStates,
  evaluateCompliancePosture,
} from './compliance-engine.js';
import {
  rotateVaultKek,
  sanitizeEvidenceSummary,
  sealEvidence,
  setEvidenceLegalHold,
  shredEvidence,
  unsealEvidence,
} from './vault-engine.js';
import {
  recordSimulatedWebhookDispatch,
  registerWebhook,
  rotateWebhookSecret,
  sanitizeWebhook,
} from './webhook-engine.js';
import {
  exportAuditChainCsv,
  exportControlsCsv,
  exportFacilitiesCsv,
  exportIncidentsCsv,
  renderRegulatoryDossierHtml,
} from './exporters.js';
import { buildOpenApiSpec } from './openapi.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '../public');
const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB

const STATIC_MIME = Object.freeze({
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
});

const STRICT_UI_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

function applySecurityHeaders(res, customCsp = null) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=(), usb=()');
  res.setHeader('Cache-Control', 'no-store');
  if (customCsp) {
    res.setHeader('Content-Security-Policy', customCsp);
  }
}

function sendJson(res, statusCode, payload) {
  applySecurityHeaders(res);
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
  });
  res.end(body);
}

function sendText(res, statusCode, contentType, text, customCsp = null, extraHeaders = {}) {
  applySecurityHeaders(res, customCsp);
  const buf = Buffer.from(text, 'utf8');
  res.writeHead(statusCode, {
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
        reject(Object.assign(new Error('Request payload exceeds 2 MB limit'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(Object.assign(new Error('Invalid JSON payload'), { statusCode: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, relPath) {
  const safePath = path.normalize(relPath).replace(/^(\.\.[/\\])+/, '');
  const fullPath = path.join(PUBLIC_DIR, safePath);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
    return false;
  }
  const ext = path.extname(fullPath).toLowerCase();
  const mime = STATIC_MIME[ext] || 'application/octet-stream';
  const content = fs.readFileSync(fullPath);
  applySecurityHeaders(res, ext === '.html' ? STRICT_UI_CSP : null);
  res.writeHead(200, {
    'Content-Type': mime,
    'Content-Length': content.length,
  });
  res.end(content);
  return true;
}

export function createApp(options = {}) {
  const store = new DataStore({
    filePath: options.dataFile ?? null,
    seedOptions: {
      apiKey: options.apiKey || process.env.LNGSECFORGE_API_KEY,
      totpSecret: options.totpSecret || process.env.LNGSECFORGE_TOTP_SECRET,
    },
  });
  const sseHub = new SseHub();

  function isAdminAuthorized(req) {
    const provided =
      req.headers['x-api-key'] ||
      (typeof req.headers.authorization === 'string' &&
      req.headers.authorization.startsWith('Bearer ')
        ? req.headers.authorization.slice(7).trim()
        : '');
    return timingSafeEqualStr(String(provided || ''), store.data.meta.apiKey);
  }

  function requireAdmin(req, res) {
    if (!isAdminAuthorized(req)) {
      sendJson(res, 401, { error: 'Unauthorized — valid X-API-Key required' });
      return false;
    }
    return true;
  }

  function emitEvent(eventType, payload) {
    sseHub.broadcast(eventType, payload);
    recordSimulatedWebhookDispatch(store.data, eventType, payload);
  }

  const server = http.createServer(async (req, res) => {
    try {
      const parsedUrl = new URL(req.url || '/', 'http://localhost');
      const pathname = parsedUrl.pathname;
      const method = (req.method || 'GET').toUpperCase();

      // Static UI & Assets
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        if (serveStaticFile(res, 'index.html')) return;
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        if (serveStaticFile(res, 'portal.html')) return;
      }
      if (
        method === 'GET' &&
        (pathname === '/styles.css' ||
          pathname === '/app.js' ||
          pathname === '/portal.js' ||
          pathname === '/widget.js')
      ) {
        if (serveStaticFile(res, pathname.slice(1))) return;
      }

      // Public JWKS & Health & OpenAPI & Widget Status
      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, store.getJwks());
      }

      if (method === 'GET' && pathname === '/api/v1/health') {
        const audit = verifyAuditChain(store.data.auditChain);
        return sendJson(res, 200, {
          status: 'ok',
          service: 'LNGSecForge',
          version: store.data.meta.version,
          facilitiesCount: store.data.facilities.length,
          globalEmergencyFreeze: store.data.meta.globalEmergencyFreeze,
          activeSigningKid: store.getActiveSigningKey().kid,
          activeKekVersion: store.data.vaultKeks.find((k) => k.status === 'active')?.version || 1,
          auditChainIntact: audit.intact,
          auditEntries: audit.count,
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/api/v1/openapi.json') {
        return sendJson(res, 200, buildOpenApiSpec(req.headers.host));
      }

      if (method === 'GET' && pathname === '/api/v1/widget/summary') {
        const facId = parsedUrl.searchParams.get('facilityId') || store.data.facilities[0]?.id;
        const fac = store.data.facilities.find((f) => f.id === facId);
        if (!fac) return sendJson(res, 404, { error: 'Facility not found' });
        const posture = evaluateCompliancePosture(fac, store.data.waivers);
        return sendJson(res, 200, {
          service: 'LNGSecForge',
          facilityId: fac.id,
          facilityName: fac.name,
          riskTier: fac.classification.riskTier,
          complianceScorePct: posture.scorePct,
          auditReady: posture.auditRegressionGatePassed,
          emergencyFreeze: store.data.meta.globalEmergencyFreeze,
          frameworksCount: fac.classification.applicableFrameworks.length,
        });
      }

      // Offline / Public Certificate Verifier
      if (method === 'POST' && pathname === '/api/v1/certs/verify') {
        const body = await readJsonBody(req);
        const result = verifyCertificate(body.token, store.data.signingKeys, {
          expectedPrefix: body.expectedPrefix,
          revokedJtis: store.data.revokedJtis,
        });
        return sendJson(res, result.valid ? 200 : 400, result);
      }

      // Zero-Leakage PIN-Gated Regulator Portal View (Bearer LNPT1 + PIN)
      if (method === 'POST' && pathname === '/api/v1/portal/view') {
        const body = await readJsonBody(req);
        const authHeader = String(req.headers.authorization || '');
        const token = authHeader.startsWith('Bearer ')
          ? authHeader.slice(7).trim()
          : String(body.token || '');
        const verified = verifyCertificate(token, store.data.signingKeys, {
          expectedPrefix: 'LNPT1',
          revokedJtis: store.data.revokedJtis,
        });
        if (!verified.valid) {
          return sendJson(res, 401, { error: `Portal token invalid: ${verified.error}` });
        }
        const grant = store.data.portalGrants.find((g) => g.jti === verified.jti);
        if (!grant || grant.revoked) {
          return sendJson(res, 401, { error: 'Portal grant revoked or not found' });
        }
        if (!verifyPin(body.pin, grant.pinHash)) {
          return sendJson(res, 403, { error: 'Invalid regulator access PIN' });
        }
        const fac = store.data.facilities.find((f) => f.id === grant.facilityId);
        if (!fac) {
          return sendJson(res, 404, { error: 'Scoped facility not found' });
        }
        const posture = evaluateCompliancePosture(fac, store.data.waivers);
        // Zero-Leakage Guarantee: strictly return ONLY data belonging to grant.facilityId
        const scopedSafety = store.data.safetyGateRuns
          .filter((r) => r.facilityId === fac.id)
          .slice(-5);
        const scopedTelemetry = store.data.telemetryRuns
          .filter((r) => r.facilityId === fac.id)
          .slice(-5);
        const scopedIncidents = store.data.incidents
          .filter((i) => i.facilityId === fac.id)
          .map((i) => ({
            id: i.id,
            title: i.title,
            severity: i.severity,
            detectedAt: i.detectedAt,
            statutoryClocks: i.evaluation.statutoryClocks,
            financialExposure: i.evaluation.financialExposure,
          }));
        const scopedEvidence = store.data.vaultEvidence
          .filter((e) => e.facilityId === fac.id && !e.shredded)
          .map(sanitizeEvidenceSummary);

        return sendJson(res, 200, {
          regulatorAuthority: grant.authorityName,
          jti: grant.jti,
          expiresAt: grant.expiresAt,
          facility: {
            id: fac.id,
            name: fac.name,
            operator: fac.operator,
            location: fac.location,
            facilityType: fac.facilityType,
            jurisdiction: fac.jurisdiction,
            identifiers: fac.identifiers,
            classification: fac.classification,
            scopeCertToken: fac.scopeCertToken,
          },
          posture,
          safetyGateRuns: scopedSafety,
          telemetryRuns: scopedTelemetry,
          incidents: scopedIncidents,
          evidenceManifest: scopedEvidence,
          jwks: store.getJwks(),
        });
      }

      // Real-Time SSE Stream (Admin API key via header or query token for EventSource)
      if (method === 'GET' && pathname === '/api/v1/events') {
        const qKey = parsedUrl.searchParams.get('apiKey') || '';
        if (!isAdminAuthorized(req) && !timingSafeEqualStr(qKey, store.data.meta.apiKey)) {
          return sendJson(res, 401, { error: 'Unauthorized SSE subscription' });
        }
        sseHub.subscribe(req, res);
        return;
      }

      // All remaining /api/v1/* endpoints require Admin API Key
      if (pathname.startsWith('/api/v1/')) {
        if (!requireAdmin(req, res)) return;
      }

      // Admin Dashboard Summary + Operator Demo TOTP Helper (only for authenticated admin)
      if (method === 'GET' && pathname === '/api/v1/dashboard') {
        const audit = verifyAuditChain(store.data.auditChain);
        const facilitiesSummary = store.data.facilities.map((f) => {
          const posture = evaluateCompliancePosture(f, store.data.waivers);
          return {
            ...f,
            complianceScorePct: posture.scorePct,
            auditRegressionGatePassed: posture.auditRegressionGatePassed,
            blockersCount: posture.blockers.length,
          };
        });
        return sendJson(res, 200, {
          service: 'LNGSecForge',
          version: store.data.meta.version,
          globalEmergencyFreeze: store.data.meta.globalEmergencyFreeze,
          freezeReason: store.data.meta.freezeReason,
          activeSigningKid: store.getActiveSigningKey().kid,
          activeKekVersion: store.data.vaultKeks.find((k) => k.status === 'active')?.version || 1,
          auditChain: audit,
          counts: {
            facilities: store.data.facilities.length,
            safetyGateRuns: store.data.safetyGateRuns.length,
            firmwareRuns: store.data.firmwareRuns.length,
            telemetryRuns: store.data.telemetryRuns.length,
            incidents: store.data.incidents.length,
            waivers: store.data.waivers.length,
            vendors: store.data.vendors.length,
            vaultEvidence: store.data.vaultEvidence.filter((e) => !e.shredded).length,
            webhooks: store.data.webhooks.length,
            portalGrants: store.data.portalGrants.filter((g) => !g.revoked).length,
          },
          facilities: facilitiesSummary,
        });
      }

      // Authenticated TOTP current-code preview (supports Operator UI 2FA workflow)
      if (method === 'GET' && pathname === '/api/v1/security/totp-preview') {
        return sendJson(res, 200, {
          currentCode: computeTotp(store.data.meta.totpSecret),
          stepSeconds: 30,
          note: 'RFC 6238 6-digit TOTP preview for authenticated local operator console',
        });
      }

      // Domain Validators Endpoint
      if (method === 'POST' && pathname === '/api/v1/validators/check') {
        const body = await readJsonBody(req);
        const results = {};
        if (body.phmsaLngId !== undefined) results.phmsaLngId = validatePhmsaLngId(body.phmsaLngId);
        if (body.fercDocket !== undefined) results.fercDocket = validateFercDocket(body.fercDocket);
        if (body.uscgFacilityId !== undefined) results.uscgFacilityId = validateUscgFacilityId(body.uscgFacilityId);
        if (body.imoNumber !== undefined) results.imoNumber = validateImoNumber(body.imoNumber);
        if (body.eicCode !== undefined) results.eicCode = validateEicCode(body.eicCode);
        if (body.assetId !== undefined) results.assetId = validateLngAssetId(body.assetId);
        const allValid = Object.values(results).every((r) => r.valid);
        return sendJson(res, allValid ? 200 : 422, { allValid, results });
      }

      // Facilities CRUD & Scope Classifier
      if (method === 'GET' && pathname === '/api/v1/facilities') {
        return sendJson(res, 200, {
          facilities: store.data.facilities.map((f) => ({
            ...f,
            posture: evaluateCompliancePosture(f, store.data.waivers),
          })),
        });
      }

      if (method === 'POST' && pathname === '/api/v1/facilities') {
        const body = await readJsonBody(req);
        if (!body.name) return sendJson(res, 400, { error: 'Facility name is required' });
        const ids = body.identifiers || {};
        if (ids.phmsaLngId) {
          const v = validatePhmsaLngId(ids.phmsaLngId);
          if (!v.valid) return sendJson(res, 422, { error: v.error });
          ids.phmsaLngId = v.normalized;
        }
        if (ids.fercDocket) {
          const v = validateFercDocket(ids.fercDocket);
          if (!v.valid) return sendJson(res, 422, { error: v.error });
          ids.fercDocket = v.normalized;
        }
        if (ids.uscgFacilityId) {
          const v = validateUscgFacilityId(ids.uscgFacilityId);
          if (!v.valid) return sendJson(res, 422, { error: v.error });
          ids.uscgFacilityId = v.normalized;
        }
        if (ids.imoNumber) {
          const v = validateImoNumber(ids.imoNumber);
          if (!v.valid) return sendJson(res, 422, { error: v.error });
          ids.imoNumber = v.normalized;
        }
        if (ids.eicCode) {
          const v = validateEicCode(ids.eicCode);
          if (!v.valid) return sendJson(res, 422, { error: v.error });
          ids.eicCode = v.normalized;
        }
        if (ids.primaryAssetId) {
          const v = validateLngAssetId(ids.primaryAssetId);
          if (!v.valid) return sendJson(res, 422, { error: v.error });
          ids.primaryAssetId = v.normalized;
        }

        const classification = classifyLngFacility(body);
        const facilityId = generateId('fac');
        const cert = signCertificate(
          'LNSC1',
          {
            facilityId,
            name: body.name,
            riskTier: classification.riskTier,
            sevesoTier: classification.sevesoTier,
            frameworks: classification.applicableFrameworks,
          },
          store.getActiveSigningKey()
        );
        const facility = {
          id: facilityId,
          name: String(body.name).trim(),
          operator: String(body.operator || 'LNG Terminal Operator').trim(),
          location: String(body.location || 'Unspecified').trim(),
          facilityType: classification.facilityType,
          jurisdiction: classification.jurisdiction,
          storageCapacityM3: classification.storageCapacityM3,
          throughputMtpa: classification.throughputMtpa,
          waterfrontMarine: classification.waterfrontMarine,
          fsruOffshore: classification.fsruOffshore,
          identifiers: ids,
          classification,
          controls: createInitialControlStates(),
          scopeCertToken: cert.token,
          createdAt: new Date().toISOString(),
        };
        store.data.facilities.push(facility);
        appendAuditChain(store.data.auditChain, {
          action: 'FACILITY_REGISTERED',
          actor: body.actor || 'admin',
          facilityId: facility.id,
          summary: `Registered ${facility.name} (${classification.riskTier}, Seveso ${classification.sevesoTier})`,
          metadata: { jti: cert.jti },
        });
        store.save();
        emitEvent('facility.registered', { facilityId: facility.id, name: facility.name, riskTier: classification.riskTier });
        return sendJson(res, 201, { facility, certificate: cert });
      }

      // 5-Hard-Block Safety-PLC / SIGTTO SSL / Tank Rollover Gate
      if (method === 'POST' && pathname === '/api/v1/gates/safety-plc') {
        const body = await readJsonBody(req);
        const facility = store.data.facilities.find((f) => f.id === body.facilityId);
        if (!facility) return sendJson(res, 404, { error: 'Facility not found' });
        if (body.assetId) {
          const av = validateLngAssetId(body.assetId);
          if (!av.valid) return sendJson(res, 422, { error: av.error });
        }
        const evaluation = evaluateSafetyPlcGate(body);
        const cert = signCertificate(
          'LNSG1',
          {
            facilityId: facility.id,
            assetId: body.assetId || facility.identifiers.primaryAssetId || null,
            verdict: evaluation.verdict,
            safetyScorePct: evaluation.safetyScorePct,
            failedBlockCodes: evaluation.failedBlockCodes,
          },
          store.getActiveSigningKey()
        );
        const run = {
          id: generateId('sgr'),
          facilityId: facility.id,
          assetId: body.assetId || facility.identifiers.primaryAssetId || null,
          evaluation,
          certificateToken: cert.token,
          createdAt: new Date().toISOString(),
        };
        store.data.safetyGateRuns.push(run);
        appendAuditChain(store.data.auditChain, {
          action: 'SAFETY_PLC_GATE_EVALUATED',
          actor: body.actor || 'admin',
          facilityId: facility.id,
          targetId: run.id,
          summary: `5-Hard-Block Safety-PLC/SSL Gate ${evaluation.verdict} (${evaluation.safetyScorePct}%)`,
          metadata: { failedBlockCodes: evaluation.failedBlockCodes, jti: cert.jti },
        });
        store.save();
        emitEvent('gate.safety_plc', { facilityId: facility.id, verdict: evaluation.verdict, score: evaluation.safetyScorePct });
        return sendJson(res, evaluation.verdict === 'PASS' ? 200 : 423, { run, certificate: cert });
      }

      // Global Emergency Freeze Kill-Switch (HTTP 451 Enforcement)
      if (method === 'GET' && pathname === '/api/v1/emergency-freeze') {
        return sendJson(res, 200, {
          globalEmergencyFreeze: store.data.meta.globalEmergencyFreeze,
          reason: store.data.meta.freezeReason,
          updatedAt: store.data.meta.freezeUpdatedAt,
        });
      }

      if (method === 'POST' && pathname === '/api/v1/emergency-freeze') {
        const body = await readJsonBody(req);
        if (!verifyTotp(store.data.meta.totpSecret, body.totpCode)) {
          return sendJson(res, 403, { error: 'Valid 6-digit Dual-Control 2FA TOTP code required to toggle Emergency Freeze' });
        }
        store.data.meta.globalEmergencyFreeze = Boolean(body.active);
        store.data.meta.freezeReason = body.reason || (body.active ? 'Emergency Cryogenic OT Freeze Activated' : 'Freeze Lifted');
        store.data.meta.freezeUpdatedAt = new Date().toISOString();
        appendAuditChain(store.data.auditChain, {
          action: store.data.meta.globalEmergencyFreeze ? 'EMERGENCY_FREEZE_ACTIVATED' : 'EMERGENCY_FREEZE_LIFTED',
          actor: body.actor || 'safety-officer',
          summary: store.data.meta.freezeReason,
        });
        store.save();
        emitEvent('emergency.freeze', {
          active: store.data.meta.globalEmergencyFreeze,
          reason: store.data.meta.freezeReason,
        });
        return sendJson(res, 200, {
          globalEmergencyFreeze: store.data.meta.globalEmergencyFreeze,
          reason: store.data.meta.freezeReason,
          updatedAt: store.data.meta.freezeUpdatedAt,
        });
      }

      // Signed Cryogenic PLC / ESD / SSL Firmware OTA Gate
      if (method === 'POST' && pathname === '/api/v1/gates/firmware-ota') {
        const body = await readJsonBody(req);
        const facility = store.data.facilities.find((f) => f.id === body.facilityId);
        if (!facility) return sendJson(res, 404, { error: 'Facility not found' });
        const dualControlApproved =
          Boolean(body.secondApprover) && verifyTotp(store.data.meta.totpSecret, body.totpCode);
        const evaluation = evaluateFirmwareOtaGate(
          { ...body, dualControlApproved },
          { globalEmergencyFreeze: store.data.meta.globalEmergencyFreeze }
        );
        const cert = signCertificate(
          'LNFW1',
          {
            facilityId: facility.id,
            firmwareVersion: body.firmwareVersion || 'unknown',
            sha256Digest: body.sha256Digest || null,
            verdict: evaluation.verdict,
          },
          store.getActiveSigningKey()
        );
        const run = {
          id: generateId('fwr'),
          facilityId: facility.id,
          firmwareVersion: body.firmwareVersion || 'unknown',
          targetAssetId: body.targetAssetId || facility.identifiers.primaryAssetId || null,
          evaluation,
          certificateToken: cert.token,
          createdAt: new Date().toISOString(),
        };
        store.data.firmwareRuns.push(run);
        appendAuditChain(store.data.auditChain, {
          action: 'FIRMWARE_OTA_GATE_EVALUATED',
          actor: body.actor || 'admin',
          facilityId: facility.id,
          targetId: run.id,
          summary: `Firmware OTA ${run.firmwareVersion} verdict=${evaluation.verdict} (HTTP ${evaluation.httpStatus})`,
          metadata: { jti: cert.jti, httpStatus: evaluation.httpStatus },
        });
        store.save();
        emitEvent('gate.firmware_ota', { facilityId: facility.id, verdict: evaluation.verdict, version: run.firmwareVersion });
        return sendJson(res, evaluation.httpStatus, { run, certificate: cert });
      }

      // Cryogenic Physics, Tank Rollover & Methane Telemetry Integrity Engine
      if (method === 'POST' && pathname === '/api/v1/telemetry/cryogenic') {
        const body = await readJsonBody(req);
        const facility = store.data.facilities.find((f) => f.id === body.facilityId);
        if (!facility) return sendJson(res, 404, { error: 'Facility not found' });
        const evaluation = evaluateCryogenicTelemetry(body);
        const cert = signCertificate(
          'LNCR1',
          {
            facilityId: facility.id,
            tankTag: body.tankTag || 'TK-01',
            status: evaluation.status,
            rolloverRisk: evaluation.rolloverRisk,
            replayFreezeDetected: evaluation.replayFreezeDetected,
            totalCh4EmittedKg: evaluation.methaneCompliance.totalCh4EmittedKg,
            cargoValueUsdCents: evaluation.valuation.cargoValueUsdCents,
          },
          store.getActiveSigningKey()
        );
        const run = {
          id: generateId('tel'),
          facilityId: facility.id,
          tankTag: body.tankTag || 'TK-01',
          evaluation,
          certificateToken: cert.token,
          createdAt: new Date().toISOString(),
        };
        store.data.telemetryRuns.push(run);
        appendAuditChain(store.data.auditChain, {
          action: 'CRYOGENIC_TELEMETRY_EVALUATED',
          actor: body.actor || 'admin',
          facilityId: facility.id,
          targetId: run.id,
          summary: `Tank ${run.tankTag} telemetry=${evaluation.status}, rollover=${evaluation.rolloverRisk}`,
          metadata: { anomalies: evaluation.anomalies.map((a) => a.code), jti: cert.jti },
        });
        store.save();
        emitEvent('telemetry.cryogenic', { facilityId: facility.id, status: evaluation.status, rolloverRisk: evaluation.rolloverRisk });
        return sendJson(res, 200, { run, certificate: cert });
      }

      // Cyber-Physical & LNG Release Incident Studio
      if (method === 'GET' && pathname === '/api/v1/incidents') {
        return sendJson(res, 200, { incidents: store.data.incidents });
      }

      if (method === 'POST' && pathname === '/api/v1/incidents') {
        const body = await readJsonBody(req);
        const facility = store.data.facilities.find((f) => f.id === body.facilityId);
        if (!facility) return sendJson(res, 404, { error: 'Facility not found' });
        const evaluation = evaluateLngIncident({
          ...body,
          jurisdiction: body.jurisdiction || facility.jurisdiction,
          waterfrontMarine: body.waterfrontMarine ?? facility.waterfrontMarine,
        });
        const incidentId = generateId('inc');
        const cert = signCertificate(
          'LNIN1',
          {
            incidentId,
            facilityId: facility.id,
            title: body.title || 'LNG Cyber-Physical Incident',
            severity: evaluation.severity,
            totalUsdExposureCents: evaluation.financialExposure.totalUsdExposureCents,
            totalEurExposure: evaluation.financialExposure.totalEurExposure,
          },
          store.getActiveSigningKey()
        );
        const incident = {
          id: incidentId,
          facilityId: facility.id,
          title: String(body.title || 'LNG Cyber-Physical Incident'),
          category: String(body.category || 'SSL_CYBER_DISRUPTION').toUpperCase(),
          severity: evaluation.severity,
          jurisdiction: evaluation.jurisdiction,
          detectedAt: evaluation.detectedAt,
          evaluation,
          certificateToken: cert.token,
          createdAt: new Date().toISOString(),
        };
        store.data.incidents.push(incident);
        appendAuditChain(store.data.auditChain, {
          action: 'INCIDENT_RECORDED',
          actor: body.actor || 'incident-commander',
          facilityId: facility.id,
          targetId: incident.id,
          summary: `${incident.severity} incident: ${incident.title} (USD ${evaluation.financialExposure.totalUsdFormatted}, EUR ${evaluation.financialExposure.totalEurFormatted})`,
          metadata: { jti: cert.jti },
        });
        store.save();
        emitEvent('incident.recorded', { incidentId: incident.id, facilityId: facility.id, severity: incident.severity });
        return sendJson(res, 201, { incident, certificate: cert });
      }

      // 18-Control Compliance Posture & Control Updates
      const controlsMatch = pathname.match(/^\/api\/v1\/controls\/([^/]+)$/);
      if (controlsMatch) {
        const facility = store.data.facilities.find((f) => f.id === controlsMatch[1]);
        if (!facility) return sendJson(res, 404, { error: 'Facility not found' });
        if (method === 'GET') {
          return sendJson(res, 200, evaluateCompliancePosture(facility, store.data.waivers));
        }
        if (method === 'PATCH') {
          const body = await readJsonBody(req);
          const def = CONTROL_CATALOG.find((c) => c.id === body.controlId);
          if (!def) return sendJson(res, 404, { error: `Unknown control ID: ${body.controlId}` });
          const nextStatus = String(body.status || '').toUpperCase();
          if (!['PASS', 'FAIL'].includes(nextStatus)) {
            return sendJson(res, 400, { error: 'Status must be PASS or FAIL' });
          }
          facility.controls[def.id] = {
            controlId: def.id,
            status: nextStatus,
            evidenceRef: body.evidenceRef || null,
            notes: body.notes || '',
            updatedAt: new Date().toISOString(),
            updatedBy: body.actor || 'admin',
          };
          appendAuditChain(store.data.auditChain, {
            action: 'CONTROL_STATUS_UPDATED',
            actor: body.actor || 'admin',
            facilityId: facility.id,
            targetId: def.id,
            summary: `Control ${def.id} updated to ${nextStatus}`,
          });
          store.save();
          return sendJson(res, 200, evaluateCompliancePosture(facility, store.data.waivers));
        }
      }

      // Dual-Control 2FA Waivers (Non-Waivable LNG-01..LNG-04 -> HTTP 403)
      if (method === 'GET' && pathname === '/api/v1/waivers') {
        return sendJson(res, 200, { waivers: store.data.waivers });
      }

      if (method === 'POST' && pathname === '/api/v1/waivers') {
        const body = await readJsonBody(req);
        const facility = store.data.facilities.find((f) => f.id === body.facilityId);
        if (!facility) return sendJson(res, 404, { error: 'Facility not found' });
        const controlId = String(body.controlId || '').toUpperCase();
        const def = CONTROL_CATALOG.find((c) => c.id === controlId);
        if (!def) return sendJson(res, 404, { error: `Unknown controlId: ${controlId}` });
        if (NON_WAIVABLE_CONTROL_IDS.includes(controlId) || !def.waivable) {
          return sendJson(res, 403, {
            error: `NON-WAIVABLE SAFETY INVARIANT: Control ${controlId} (${def.title}) cannot be waived under any circumstance`,
            controlId,
            nonWaivableInvariants: NON_WAIVABLE_CONTROL_IDS,
          });
        }
        if (!body.approver || !verifyTotp(store.data.meta.totpSecret, body.totpCode)) {
          return sendJson(res, 403, { error: 'Dual-control approver name and valid 6-digit 2FA TOTP code required' });
        }
        const ttlDays = Math.min(90, Math.max(1, Number(body.ttlDays || 30)));
        const expiresAt = new Date(Date.now() + ttlDays * 86400000).toISOString();
        const waiverId = generateId('wvr');
        const cert = signCertificate(
          'LNWV1',
          {
            waiverId,
            facilityId: facility.id,
            controlId,
            approver: body.approver,
            expiresAt,
            compensatingControl: body.compensatingControl || 'Documented manual safeguard',
          },
          store.getActiveSigningKey()
        );
        const waiver = {
          id: waiverId,
          facilityId: facility.id,
          controlId,
          justification: String(body.justification || ''),
          compensatingControl: String(body.compensatingControl || 'Documented manual safeguard'),
          approver: String(body.approver),
          status: 'ACTIVE',
          expiresAt,
          certificateToken: cert.token,
          createdAt: new Date().toISOString(),
        };
        store.data.waivers.push(waiver);
        appendAuditChain(store.data.auditChain, {
          action: 'RISK_WAIVER_ISSUED',
          actor: body.approver,
          facilityId: facility.id,
          targetId: waiver.id,
          summary: `Issued ${ttlDays}d waiver for ${controlId} approved via 2FA TOTP`,
          metadata: { jti: cert.jti },
        });
        store.save();
        return sendJson(res, 201, { waiver, certificate: cert });
      }

      // Vendor / Cryogenic EPC / Loading-Arm OEM Attestations (LNVN1)
      if (method === 'GET' && pathname === '/api/v1/vendors') {
        return sendJson(res, 200, { vendors: store.data.vendors });
      }

      if (method === 'POST' && pathname === '/api/v1/vendors') {
        const body = await readJsonBody(req);
        const facility = store.data.facilities.find((f) => f.id === body.facilityId);
        if (!facility) return sendJson(res, 404, { error: 'Facility not found' });
        if (!body.vendorName) return sendJson(res, 400, { error: 'vendorName is required' });
        const vendorId = generateId('vnd');
        const cert = signCertificate(
          'LNVN1',
          {
            vendorId,
            facilityId: facility.id,
            vendorName: body.vendorName,
            category: body.category || 'CRYOGENIC_EPC',
            iec62443Certified: Boolean(body.iec62443Certified),
            fatMalwareScanClean: Boolean(body.fatMalwareScanClean),
          },
          store.getActiveSigningKey()
        );
        const vendor = {
          id: vendorId,
          facilityId: facility.id,
          vendorName: String(body.vendorName),
          category: String(body.category || 'CRYOGENIC_EPC').toUpperCase(),
          scope: String(body.scope || 'Cryogenic OT Supply Chain'),
          iec62443Certified: Boolean(body.iec62443Certified),
          fatMalwareScanClean: Boolean(body.fatMalwareScanClean),
          zeroHardcodedCreds: Boolean(body.zeroHardcodedCreds ?? true),
          expiresAt: new Date(Date.now() + 365 * 86400000).toISOString(),
          certificateToken: cert.token,
          createdAt: new Date().toISOString(),
        };
        store.data.vendors.push(vendor);
        appendAuditChain(store.data.auditChain, {
          action: 'VENDOR_ATTESTATION_ISSUED',
          actor: body.actor || 'admin',
          facilityId: facility.id,
          targetId: vendor.id,
          summary: `Issued LNVN1 attestation for ${vendor.vendorName}`,
          metadata: { jti: cert.jti },
        });
        store.save();
        return sendJson(res, 201, { vendor, certificate: cert });
      }

      // Executive Audit Pack Certificate (LNPA1) — Gated by Audit Regression Gate
      const packMatch = pathname.match(/^\/api\/v1\/audit-pack\/([^/]+)$/);
      if (method === 'POST' && packMatch) {
        const facility = store.data.facilities.find((f) => f.id === packMatch[1]);
        if (!facility) return sendJson(res, 404, { error: 'Facility not found' });
        const posture = evaluateCompliancePosture(facility, store.data.waivers);
        if (!posture.auditRegressionGatePassed) {
          return sendJson(res, 409, {
            error: 'AUDIT REGRESSION GATE BLOCKED — resolve critical / non-waivable control failures before sealing LNPA1 Executive Audit Pack',
            blockers: posture.blockers,
          });
        }
        const audit = verifyAuditChain(store.data.auditChain);
        const cert = signCertificate(
          'LNPA1',
          {
            facilityId: facility.id,
            facilityName: facility.name,
            complianceScorePct: posture.scorePct,
            passedControls: posture.passed,
            waivedControls: posture.waived,
            auditChainHeadHash: audit.headHash,
            auditChainIntact: audit.intact,
            frameworks: facility.classification.applicableFrameworks,
          },
          store.getActiveSigningKey()
        );
        appendAuditChain(store.data.auditChain, {
          action: 'EXECUTIVE_AUDIT_PACK_SEALED',
          actor: 'admin',
          facilityId: facility.id,
          summary: `Sealed LNPA1 Executive Audit Pack (${posture.scorePct}% score)`,
          metadata: { jti: cert.jti },
        });
        store.save();
        return sendJson(res, 201, { facilityId: facility.id, posture, audit, certificate: cert });
      }

      // 15-Year AES-256-GCM Live-Metadata AAD Evidence Vault
      if (method === 'GET' && pathname === '/api/v1/vault/evidence') {
        const facFilter = parsedUrl.searchParams.get('facilityId');
        const list = store.data.vaultEvidence
          .filter((e) => !facFilter || e.facilityId === facFilter)
          .map(sanitizeEvidenceSummary);
        return sendJson(res, 200, {
          activeKekVersion: store.data.vaultKeks.find((k) => k.status === 'active')?.version || 1,
          evidence: list,
        });
      }

      if (method === 'POST' && pathname === '/api/v1/vault/evidence') {
        const body = await readJsonBody(req);
        const summary = sealEvidence(store.data, body);
        appendAuditChain(store.data.auditChain, {
          action: 'VAULT_EVIDENCE_SEALED',
          actor: body.actor || 'admin',
          facilityId: summary.facilityId,
          targetId: summary.id,
          summary: `Sealed 15-yr AES-256-GCM artifact '${summary.title}' (KEK v${summary.kekVersion})`,
        });
        store.save();
        return sendJson(res, 201, { evidence: summary });
      }

      if (method === 'POST' && pathname === '/api/v1/vault/rotate-kek') {
        const result = rotateVaultKek(store.data);
        appendAuditChain(store.data.auditChain, {
          action: 'VAULT_KEK_ROTATED',
          actor: 'admin',
          summary: `Rotated Vault KEK v${result.previousVersion} -> v${result.activeVersion} (${result.reEncryptedCount} artifacts re-encrypted)`,
        });
        store.save();
        return sendJson(res, 200, result);
      }

      const unsealMatch = pathname.match(/^\/api\/v1\/vault\/evidence\/([^/]+)\/unseal$/);
      if (method === 'GET' && unsealMatch) {
        const out = unsealEvidence(store.data, unsealMatch[1]);
        if (!out.found) return sendJson(res, 404, out);
        if (out.shredded) return sendJson(res, 410, out);
        if (out.tamperDetected) return sendJson(res, 409, out);
        return sendJson(res, 200, out);
      }

      const holdMatch = pathname.match(/^\/api\/v1\/vault\/evidence\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && holdMatch) {
        const body = await readJsonBody(req);
        const out = setEvidenceLegalHold(store.data, holdMatch[1], Boolean(body.legalHold), body.actor || 'admin');
        if (!out.ok) return sendJson(res, out.status, out);
        appendAuditChain(store.data.auditChain, {
          action: 'VAULT_LEGAL_HOLD_UPDATED',
          actor: body.actor || 'admin',
          facilityId: out.evidence.facilityId,
          targetId: out.evidence.id,
          summary: `Set legalHold=${out.evidence.legalHold} with Live-Metadata AAD re-encryption`,
        });
        store.save();
        return sendJson(res, 200, out);
      }

      const shredMatch = pathname.match(/^\/api\/v1\/vault\/evidence\/([^/]+)\/shred$/);
      if (method === 'POST' && shredMatch) {
        const body = await readJsonBody(req);
        if (!verifyTotp(store.data.meta.totpSecret, body.totpCode)) {
          return sendJson(res, 403, { error: 'Valid 6-digit Dual-Control 2FA TOTP code required to shred vault evidence' });
        }
        const out = shredEvidence(store.data, shredMatch[1], body.actor || 'admin', body.reason);
        if (!out.ok) return sendJson(res, out.status, out);
        appendAuditChain(store.data.auditChain, {
          action: 'VAULT_EVIDENCE_SHREDDED',
          actor: body.actor || 'admin',
          facilityId: out.evidence.facilityId,
          targetId: out.evidence.id,
          summary: `Cryptographically zeroized vault artifact ${out.evidence.id}`,
        });
        store.save();
        return sendJson(res, 200, out);
      }

      // Ed25519 Signing Key Rotation
      if (method === 'POST' && pathname === '/api/v1/certs/rotate-key') {
        const prev = store.getActiveSigningKey();
        if (prev) {
          prev.status = 'retired';
          prev.retiredAt = new Date().toISOString();
        }
        const nextKey = generateEd25519KeyRecord('lngsf');
        store.data.signingKeys.push(nextKey);
        appendAuditChain(store.data.auditChain, {
          action: 'ED25519_KEY_ROTATED',
          actor: 'admin',
          summary: `Rotated Ed25519 signing key ${prev?.kid} -> ${nextKey.kid} (previous key retained in JWKS for offline verification)`,
        });
        store.save();
        return sendJson(res, 200, {
          previousKid: prev?.kid || null,
          activeKid: nextKey.kid,
          jwksCount: store.data.signingKeys.length,
        });
      }

      // Zero-Leakage Regulator Portal Grants (LNPT1 + PIN + Instant JTI Revocation)
      if (method === 'GET' && pathname === '/api/v1/portal/tokens') {
        return sendJson(res, 200, {
          grants: store.data.portalGrants.map((g) => ({
            jti: g.jti,
            facilityId: g.facilityId,
            authorityName: g.authorityName,
            expiresAt: g.expiresAt,
            revoked: g.revoked,
            revokedAt: g.revokedAt || null,
            createdAt: g.createdAt,
          })),
        });
      }

      if (method === 'POST' && pathname === '/api/v1/portal/tokens') {
        const body = await readJsonBody(req);
        const facility = store.data.facilities.find((f) => f.id === body.facilityId);
        if (!facility) return sendJson(res, 404, { error: 'Facility not found' });
        const pin = String(body.pin || '');
        if (pin.length < 6) {
          return sendJson(res, 400, { error: 'Regulator portal PIN must be at least 6 characters' });
        }
        const ttlHours = Math.min(720, Math.max(1, Number(body.ttlHours || 72)));
        const expiresAt = new Date(Date.now() + ttlHours * 3600000).toISOString();
        const authorityName = String(body.authorityName || 'USCG COTP / PHMSA Inspector');
        const cert = signCertificate(
          'LNPT1',
          {
            facilityId: facility.id,
            authorityName,
            scope: 'REGULATOR_READ_ONLY',
            expiresAt,
          },
          store.getActiveSigningKey()
        );
        const grant = {
          jti: cert.jti,
          facilityId: facility.id,
          authorityName,
          pinHash: hashPin(pin),
          expiresAt,
          revoked: false,
          createdAt: new Date().toISOString(),
        };
        store.data.portalGrants.push(grant);
        appendAuditChain(store.data.auditChain, {
          action: 'REGULATOR_PORTAL_TOKEN_ISSUED',
          actor: body.actor || 'admin',
          facilityId: facility.id,
          targetId: cert.jti,
          summary: `Issued PIN-gated LNPT1 portal token for ${authorityName} (TTL ${ttlHours}h)`,
        });
        store.save();
        return sendJson(res, 201, {
          jti: cert.jti,
          facilityId: facility.id,
          authorityName,
          expiresAt,
          token: cert.token,
        });
      }

      const revokeMatch = pathname.match(/^\/api\/v1\/portal\/tokens\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokeMatch) {
        const jti = revokeMatch[1];
        const grant = store.data.portalGrants.find((g) => g.jti === jti);
        if (!grant) return sendJson(res, 404, { error: 'Portal grant not found' });
        grant.revoked = true;
        grant.revokedAt = new Date().toISOString();
        if (!store.data.revokedJtis.includes(jti)) {
          store.data.revokedJtis.push(jti);
        }
        appendAuditChain(store.data.auditChain, {
          action: 'REGULATOR_PORTAL_TOKEN_REVOKED',
          actor: 'admin',
          facilityId: grant.facilityId,
          targetId: jti,
          summary: `Instantly revoked LNPT1 token ${jti}`,
        });
        store.save();
        return sendJson(res, 200, { revoked: true, jti, revokedAt: grant.revokedAt });
      }

      // SSRF-Hardened Dual-Secret Webhooks
      if (method === 'GET' && pathname === '/api/v1/webhooks') {
        return sendJson(res, 200, {
          webhooks: store.data.webhooks.map(sanitizeWebhook),
          recentDeliveries: store.data.webhookDeliveries.slice(-20).reverse(),
        });
      }

      if (method === 'POST' && pathname === '/api/v1/webhooks') {
        const body = await readJsonBody(req);
        const out = registerWebhook(store.data, body);
        if (!out.ok) return sendJson(res, out.status, out);
        appendAuditChain(store.data.auditChain, {
          action: 'WEBHOOK_REGISTERED',
          actor: body.actor || 'admin',
          targetId: out.webhook.id,
          summary: `Registered SSRF-validated webhook '${out.webhook.name}' -> ${out.webhook.url}`,
        });
        store.save();
        return sendJson(res, 201, out);
      }

      const whRotateMatch = pathname.match(/^\/api\/v1\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        const out = rotateWebhookSecret(store.data, whRotateMatch[1]);
        if (!out.ok) return sendJson(res, out.status, out);
        appendAuditChain(store.data.auditChain, {
          action: 'WEBHOOK_SECRET_ROTATED',
          actor: 'admin',
          targetId: out.webhook.id,
          summary: `Rotated dual-secret HMAC signing key for webhook ${out.webhook.id}`,
        });
        store.save();
        return sendJson(res, 200, out);
      }

      // Printable A4 HTML Regulatory Dossier (Dynamic SHA-256 CSP Style Hash)
      const dossierMatch = pathname.match(/^\/api\/v1\/export\/dossier\/([^/]+)$/);
      if (method === 'GET' && dossierMatch) {
        const facility = store.data.facilities.find((f) => f.id === dossierMatch[1]);
        if (!facility) return sendJson(res, 404, { error: 'Facility not found' });
        const audit = verifyAuditChain(store.data.auditChain);
        const { html, cspHeader } = renderRegulatoryDossierHtml(store.data, facility, audit);
        return sendText(res, 200, 'text/html; charset=utf-8', html, cspHeader);
      }

      // OWASP Formula-Neutralized Raw UTF-8 BOM CSV Exporters
      const csvMatch = pathname.match(/^\/api\/v1\/export\/csv\/([^/]+)$/);
      if (method === 'GET' && csvMatch) {
        const type = csvMatch[1].toLowerCase();
        let csv = null;
        if (type === 'facilities') csv = exportFacilitiesCsv(store.data);
        else if (type === 'incidents') csv = exportIncidentsCsv(store.data);
        else if (type === 'audit') csv = exportAuditChainCsv(store.data);
        else if (type === 'controls') {
          const fid = parsedUrl.searchParams.get('facilityId') || store.data.facilities[0]?.id;
          csv = exportControlsCsv(store.data, fid);
        }
        if (!csv) return sendJson(res, 404, { error: `Unknown CSV export type or facility: ${type}` });
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, null, {
          'Content-Disposition': `attachment; filename="lngsecforge-${type}.csv"`,
        });
      }

      // Audit Chain Verification Endpoint
      if (method === 'GET' && pathname === '/api/v1/audit/verify') {
        const verification = verifyAuditChain(store.data.auditChain);
        return sendJson(res, verification.intact ? 200 : 409, {
          ...verification,
          recentEntries: store.data.auditChain.slice(-25).reverse(),
        });
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      const code = err.statusCode || 500;
      return sendJson(res, code, { error: err.message || 'Internal Server Error' });
    }
  });

  return { server, store, sseHub };
}

// Start standalone HTTP server when invoked directly
const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);

if (isDirectRun) {
  const port = Number(process.env.PORT || 4132);
  const host = process.env.HOST || '127.0.0.1';
  const dataFile =
    process.env.LNGSECFORGE_DATA_FILE ||
    path.resolve(__dirname, '../data/lngsecforge-state.json');
  const { server, store, sseHub } = createApp({ dataFile });

  server.listen(port, host, () => {
    console.log(
      `[LNGSecForge v${store.data.meta.version}] Listening on http://${host}:${port} (Facilities: ${store.data.facilities.length}, Active KID: ${store.getActiveSigningKey().kid})`
    );
  });

  const shutdown = () => {
    sseHub.closeAll();
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
