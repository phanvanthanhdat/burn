import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DataStore } from './store.js';
import { SseHub } from './sse-hub.js';
import {
  appendAuditChain,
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
  classifyOffshoreFacility,
  evaluateBopSafetyGate,
  evaluateFirmwareOtaGate,
  evaluateOffshoreIncident,
  evaluateOffshoreTelemetry,
  validateApiWellNumber,
  validateBseeComplexId,
  validateImoNumber,
  validateNordicUkFieldId,
  validateOffshoreAssetId,
} from './rig-engine.js';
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

const MAX_BODY_BYTES = 1024 * 1024; // 1 MB JSON payload guard

const MIME_TYPES = Object.freeze({
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
});

const STRICT_UI_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

function applyBaseSecurityHeaders(res, csp = STRICT_UI_CSP) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  res.setHeader('Cache-Control', 'no-store');
  if (csp) {
    res.setHeader('Content-Security-Policy', csp);
  }
}

function sendJson(res, statusCode, payload) {
  applyBaseSecurityHeaders(res, "default-src 'none'; frame-ancestors 'none'");
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
  });
  res.end(body);
}

function sendText(res, statusCode, contentType, body, extraHeaders = {}, csp = STRICT_UI_CSP) {
  applyBaseSecurityHeaders(res, csp);
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8');
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...extraHeaders,
  });
  res.end(buf);
}

async function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;

    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        settled = true;
        const err = new Error('Payload exceeds 1MB limit');
        err.statusCode = 413;
        reject(err);
        req.resume();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (settled) return;
      settled = true;
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(raw);
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
          const err = new Error('JSON body must be an object');
          err.statusCode = 400;
          reject(err);
          return;
        }
        resolve(parsed);
      } catch {
        const err = new Error('Malformed JSON payload');
        err.statusCode = 400;
        reject(err);
      }
    });

    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      err.statusCode = 400;
      reject(err);
    });
  });
}

function extractApiKey(req, parsedUrl) {
  const headerKey = req.headers['x-api-key'];
  if (typeof headerKey === 'string' && headerKey.trim()) {
    return headerKey.trim();
  }
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.toLowerCase().startsWith('bearer ')) {
    return authHeader.slice(7).trim();
  }
  if (parsedUrl.pathname === '/api/v1/events') {
    const queryKey = parsedUrl.searchParams.get('apiKey');
    if (queryKey) return queryKey.trim();
  }
  return '';
}

function serveStaticFile(res, relativePath) {
  const cleanRel = relativePath.replace(/^\/+/, '');
  const resolved = path.resolve(PUBLIC_DIR, cleanRel);
  if (!resolved.startsWith(PUBLIC_DIR + path.sep) && resolved !== PUBLIC_DIR) {
    return sendJson(res, 403, { error: 'Forbidden path' });
  }
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
    return sendJson(res, 404, { error: 'Static asset not found' });
  }
  const ext = path.extname(resolved).toLowerCase();
  const mime = MIME_TYPES[ext] || 'application/octet-stream';
  const content = fs.readFileSync(resolved);
  const csp = ext === '.js' || ext === '.css' ? null : STRICT_UI_CSP;
  return sendText(res, 200, mime, content, {}, csp);
}

function summarizeFacility(facility, waivers) {
  const posture = evaluateCompliancePosture(facility, waivers);
  return {
    ...facility,
    postureSummary: {
      scorePct: posture.scorePct,
      passCount: posture.passCount,
      waivedCount: posture.waivedCount,
      failCount: posture.failCount,
      nonWaivableFailCount: posture.nonWaivableFailCount,
      auditRegressionGatePassed: posture.auditRegressionGatePassed,
    },
  };
}

export function createRigSecForgeServer(options = {}) {
  const apiKey = options.apiKey || process.env.RIGSECFORGE_API_KEY || 'rgsf_dev_admin_key_change_me';
  const store =
    options.store ||
    new DataStore({
      filePath: options.dataFilePath || null,
      seedOptions: options.seedOptions || {},
    });
  const sseHub = new SseHub();

  function requireAuth(req, res, parsedUrl) {
    const provided = extractApiKey(req, parsedUrl);
    if (!provided || !timingSafeEqualStr(provided, apiKey)) {
      sendJson(res, 401, { error: 'Unauthorized: valid X-API-Key header required' });
      return false;
    }
    return true;
  }

  function recordEvent(actor, action, facilityId, details, sseEventName = null, webhookEvent = null) {
    const entry = appendAuditChain(store.data.auditChain, {
      actor: actor || 'admin',
      action,
      facilityId: facilityId || 'global',
      details: details || {},
    });
    if (sseEventName) {
      sseHub.broadcast(sseEventName, {
        action,
        facilityId: facilityId || 'global',
        details: details || {},
        auditSeq: entry.seq,
      });
    }
    let deliveries = [];
    if (webhookEvent) {
      deliveries = recordSimulatedWebhookDispatch(store.data, webhookEvent, {
        facilityId: facilityId || 'global',
        action,
        details: details || {},
      });
    }
    store.save();
    return { entry, deliveries };
  }

  const server = http.createServer(async (req, res) => {
    try {
      const method = (req.method || 'GET').toUpperCase();
      const parsedUrl = new URL(req.url || '/', 'http://127.0.0.1');
      const pathname = parsedUrl.pathname;

      // ---------- PUBLIC STATIC UI & DISCOVERY ENDPOINTS ----------
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStaticFile(res, 'portal.html');
      }
      if (
        method === 'GET' &&
        ['/app.js', '/styles.css', '/portal.js', '/widget.js'].includes(pathname)
      ) {
        return serveStaticFile(res, pathname.slice(1));
      }

      if (method === 'GET' && pathname === '/api/v1/health') {
        const auditStatus = verifyAuditChain(store.data.auditChain);
        return sendJson(res, 200, {
          ok: true,
          service: store.data.meta.service,
          version: store.data.meta.version,
          emergencyFreeze: Boolean(store.data.meta.emergencyFreeze),
          freezeReason: store.data.meta.freezeReason,
          freezeActivatedAt: store.data.meta.freezeActivatedAt,
          facilityCount: store.data.facilities.length,
          activeKeyKid: store.getActiveSigningKey()?.kid || null,
          auditChainIntact: auditStatus.intact,
          auditChainLength: auditStatus.count,
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, store.getJwks());
      }

      if (method === 'GET' && pathname === '/api/v1/openapi.json') {
        return sendJson(res, 200, buildOpenApiSpec(req.headers.host));
      }

      if (method === 'POST' && pathname === '/api/v1/certs/verify') {
        const body = await readJsonBody(req);
        if (!body.token || typeof body.token !== 'string') {
          return sendJson(res, 400, { valid: false, error: 'token is required' });
        }
        const verification = verifyCertificate(body.token, store.data.signingKeys, {
          expectedPrefix: body.expectedPrefix || undefined,
          revokedJtis: store.data.revokedJtis,
        });
        return sendJson(res, verification.valid ? 200 : 400, verification);
      }

      // Public Shadow-DOM Trust Widget data endpoint (strict zero-leakage subset)
      const widgetMatch = pathname.match(/^\/api\/v1\/widget\/([^/]+)$/);
      if (method === 'GET' && widgetMatch) {
        const facilityId = decodeURIComponent(widgetMatch[1]);
        const facility = store.data.facilities.find((f) => f.id === facilityId);
        if (!facility) {
          return sendJson(res, 404, { error: 'Offshore facility not found' });
        }
        const posture = evaluateCompliancePosture(facility, store.data.waivers);
        const auditStatus = verifyAuditChain(store.data.auditChain);
        return sendJson(res, 200, {
          service: 'RigSecForge',
          facilityId: facility.id,
          facilityName: facility.name,
          facilityType: facility.facilityType,
          jurisdiction: facility.jurisdiction,
          riskTier: facility.classification.riskTier,
          scorePct: posture.scorePct,
          auditRegressionGatePassed: posture.auditRegressionGatePassed,
          emergencyFreeze: Boolean(store.data.meta.emergencyFreeze),
          auditChainIntact: auditStatus.intact,
          verifiedAt: new Date().toISOString(),
        });
      }

      // Public Zero-Leakage Regulator Portal Inspection (Token + 6-digit PIN)
      if (method === 'POST' && pathname === '/api/v1/portal/inspect') {
        const body = await readJsonBody(req);
        if (!body.token || !body.pin) {
          return sendJson(res, 400, { error: 'RGPT1 portal token and 6-digit PIN are required' });
        }
        const verified = verifyCertificate(body.token, store.data.signingKeys, {
          expectedPrefix: 'RGPT1',
          revokedJtis: store.data.revokedJtis,
        });
        if (!verified.valid) {
          return sendJson(res, 403, { error: verified.error || 'Invalid or revoked portal token' });
        }
        const tokenRec = store.data.portalTokens.find((p) => p.id === verified.payload.portalId);
        if (!tokenRec || tokenRec.revoked) {
          return sendJson(res, 403, { error: 'Portal token has been revoked or does not exist' });
        }
        if (!verifyPin(String(body.pin), tokenRec.pinHash)) {
          return sendJson(res, 403, { error: 'Invalid regulator access PIN' });
        }
        const facility = store.data.facilities.find((f) => f.id === tokenRec.facilityId);
        if (!facility) {
          return sendJson(res, 404, { error: 'Assigned offshore facility not found' });
        }
        const posture = evaluateCompliancePosture(facility, store.data.waivers);
        const auditStatus = verifyAuditChain(store.data.auditChain);
        const recentSafetyGates = store.data.safetyGateRuns
          .filter((r) => r.facilityId === facility.id)
          .slice(-5)
          .map((r) => ({
            id: r.id,
            verdict: r.result.verdict,
            blockCodes: r.result.blocks.map((b) => b.code),
            evaluatedAt: r.result.evaluatedAt,
            certType: 'RGSG1',
          }));
        const evidenceCount = store.data.vaultEvidence.filter(
          (e) => e.facilityId === facility.id && !e.shredded
        ).length;

        return sendJson(res, 200, {
          portalSession: {
            portalId: tokenRec.id,
            regulatorName: tokenRec.regulatorName,
            expiresAt: tokenRec.expiresAt,
            zeroLeakageScope: 'PUBLIC_COMPLIANCE_ATTESTATION_ONLY',
          },
          facility: {
            id: facility.id,
            name: facility.name,
            facilityType: facility.facilityType,
            jurisdiction: facility.jurisdiction,
            waterDepthMeters: facility.waterDepthMeters,
            wellPressurePsi: facility.wellPressurePsi,
            identifiers: facility.identifiers,
            classification: facility.classification,
          },
          posture: {
            scorePct: posture.scorePct,
            passCount: posture.passCount,
            waivedCount: posture.waivedCount,
            failCount: posture.failCount,
            nonWaivableFailCount: posture.nonWaivableFailCount,
            auditRegressionGatePassed: posture.auditRegressionGatePassed,
            controls: posture.controls.map((c) => ({
              id: c.id,
              domain: c.domain,
              title: c.title,
              standard: c.standard,
              waivable: c.waivable,
              effectiveStatus: c.effectiveStatus,
            })),
          },
          auditIntegrity: {
            intact: auditStatus.intact,
            entryCount: auditStatus.count,
            headHash: auditStatus.headHash,
          },
          activeSealedEvidenceCount: evidenceCount,
          recentSafetyGates,
          emergencyFreeze: Boolean(store.data.meta.emergencyFreeze),
        });
      }

      // ---------- AUTHENTICATED CONTROL-PLANE ENDPOINTS ----------
      if (!requireAuth(req, res, parsedUrl)) return;

      // SSE Telemetry & Alert Stream
      if (method === 'GET' && pathname === '/api/v1/events') {
        sseHub.subscribe(req, res);
        return;
      }

      // Facilities List & Registration
      if (method === 'GET' && pathname === '/api/v1/facilities') {
        const items = store.data.facilities.map((f) => summarizeFacility(f, store.data.waivers));
        return sendJson(res, 200, { facilities: items, total: items.length });
      }

      if (method === 'POST' && pathname === '/api/v1/facilities') {
        const body = await readJsonBody(req);
        if (!body.name || typeof body.name !== 'string' || !body.name.trim()) {
          return sendJson(res, 400, { error: 'Facility name is required' });
        }

        const ids = {};
        const validationErrors = [];

        if (body.apiWellNumber) {
          const v = validateApiWellNumber(body.apiWellNumber);
          if (!v.valid) validationErrors.push(v.error);
          else ids.apiWellNumber = v.normalized;
        }
        if (body.bseeComplexId) {
          const v = validateBseeComplexId(body.bseeComplexId);
          if (!v.valid) validationErrors.push(v.error);
          else ids.bseeComplexId = v.normalized;
        }
        if (body.imoNumber) {
          const v = validateImoNumber(body.imoNumber);
          if (!v.valid) validationErrors.push(v.error);
          else ids.imoNumber = v.normalized;
        }
        if (body.nordicUkFieldId) {
          const v = validateNordicUkFieldId(body.nordicUkFieldId);
          if (!v.valid) validationErrors.push(v.error);
          else ids.nordicUkFieldId = v.normalized;
        }
        if (body.primaryAssetId) {
          const v = validateOffshoreAssetId(body.primaryAssetId);
          if (!v.valid) validationErrors.push(v.error);
          else ids.primaryAssetId = v.normalized;
        }

        if (validationErrors.length > 0) {
          return sendJson(res, 400, {
            error: 'Offshore identifier validation failed',
            details: validationErrors,
          });
        }
        if (Object.keys(ids).length === 0) {
          return sendJson(res, 400, {
            error:
              'At least one validated offshore identifier (apiWellNumber, bseeComplexId, imoNumber, nordicUkFieldId, or primaryAssetId) is required',
          });
        }

        const classification = classifyOffshoreFacility(body);
        const facility = {
          id: generateId('fac'),
          name: body.name.trim().slice(0, 140),
          facilityType: classification.facilityType,
          jurisdiction: classification.jurisdiction,
          waterDepthMeters: classification.waterDepthMeters,
          wellPressurePsi: classification.wellPressurePsi,
          hydrocarbonInventoryTonnes: Number(classification.hydrocarbonInventoryTonnes),
          h2sPresent: classification.h2sPresent,
          crewPob: classification.crewPob,
          identifiers: {
            apiWellNumber: ids.apiWellNumber || null,
            bseeComplexId: ids.bseeComplexId || null,
            imoNumber: ids.imoNumber || null,
            nordicUkFieldId: ids.nordicUkFieldId || null,
            primaryAssetId: ids.primaryAssetId || null,
          },
          classification,
          controls: createInitialControlStates(
            Array.isArray(body.initialFailingControls) ? body.initialFailingControls : []
          ),
          createdAt: new Date().toISOString(),
        };

        const cert = signCertificate(
          'RGSC1',
          {
            facilityId: facility.id,
            name: facility.name,
            facilityType: facility.facilityType,
            jurisdiction: facility.jurisdiction,
            riskTier: classification.riskTier,
            identifiers: facility.identifiers,
          },
          store.getActiveSigningKey()
        );
        facility.scopeCertToken = cert.token;
        store.data.facilities.push(facility);

        recordEvent(
          body.actor,
          'FACILITY_REGISTERED',
          facility.id,
          { name: facility.name, riskTier: classification.riskTier, jti: cert.jti },
          'facility.registered',
          'facility.registered'
        );

        return sendJson(res, 201, {
          facility: summarizeFacility(facility, store.data.waivers),
          certificate: cert,
        });
      }

      const singleFacMatch = pathname.match(/^\/api\/v1\/facilities\/([^/]+)$/);
      if (method === 'GET' && singleFacMatch) {
        const facilityId = decodeURIComponent(singleFacMatch[1]);
        const facility = store.data.facilities.find((f) => f.id === facilityId);
        if (!facility) return sendJson(res, 404, { error: 'Offshore facility not found' });
        return sendJson(res, 200, {
          facility: summarizeFacility(facility, store.data.waivers),
          posture: evaluateCompliancePosture(facility, store.data.waivers),
        });
      }

      // 5-Hard-Block BOP / Safety-PLC Gate
      if (method === 'POST' && pathname === '/api/v1/gates/safety-plc') {
        const body = await readJsonBody(req);
        const facilityId = body.facilityId || store.data.facilities[0]?.id;
        const facility = store.data.facilities.find((f) => f.id === facilityId);
        if (!facility) return sendJson(res, 404, { error: 'Offshore facility not found' });

        const result = evaluateBopSafetyGate(body);
        const cert = signCertificate(
          'RGSG1',
          {
            facilityId: facility.id,
            verdict: result.verdict,
            passed: result.passed,
            blockCodes: result.blocks.map((b) => b.code),
          },
          store.getActiveSigningKey()
        );
        const run = {
          id: generateId('sgr'),
          facilityId: facility.id,
          result,
          certToken: cert.token,
          jti: cert.jti,
          createdAt: result.evaluatedAt,
        };
        store.data.safetyGateRuns.push(run);

        recordEvent(
          body.actor,
          result.passed ? 'SAFETY_PLC_GATE_PASS' : 'SAFETY_PLC_GATE_BLOCKED',
          facility.id,
          { runId: run.id, verdict: result.verdict, blocks: result.blocks.map((b) => b.code) },
          'gate.safety_plc',
          result.passed ? 'gate.safety_plc.pass' : 'gate.safety_plc.blocked'
        );

        return sendJson(res, result.httpStatus, { run, result, certificate: cert });
      }

      // Signed BOP / ESD Firmware OTA Gate
      if (method === 'POST' && pathname === '/api/v1/gates/firmware-ota') {
        const body = await readJsonBody(req);
        const facilityId = body.facilityId || store.data.facilities[0]?.id;
        const facility = store.data.facilities.find((f) => f.id === facilityId);
        if (!facility) return sendJson(res, 404, { error: 'Offshore facility not found' });

        const result = evaluateFirmwareOtaGate(body, Boolean(store.data.meta.emergencyFreeze));
        const cert = signCertificate(
          'RGFW1',
          {
            facilityId: facility.id,
            firmwareVersion: String(body.firmwareVersion || 'UNKNOWN'),
            sha256Digest: String(body.sha256Digest || ''),
            verdict: result.verdict,
            approved: result.approved,
          },
          store.getActiveSigningKey()
        );
        const run = {
          id: generateId('fwr'),
          facilityId: facility.id,
          result,
          certToken: cert.token,
          jti: cert.jti,
          createdAt: new Date().toISOString(),
        };
        store.data.firmwareGates.push(run);

        recordEvent(
          body.actor,
          result.approved ? 'FIRMWARE_OTA_APPROVED' : 'FIRMWARE_OTA_BLOCKED',
          facility.id,
          { runId: run.id, verdict: result.verdict, reasons: result.reasons },
          'gate.firmware_ota',
          result.approved ? 'gate.firmware_ota.approved' : 'gate.firmware_ota.blocked'
        );

        return sendJson(res, result.httpStatus, { run, result, certificate: cert });
      }

      // Global Offshore Emergency Freeze Kill-Switch (2FA TOTP protected)
      if (method === 'POST' && pathname === '/api/v1/emergency-freeze') {
        const body = await readJsonBody(req);
        if (!verifyTotp(store.data.meta.totpSecret, body.totpCode)) {
          return sendJson(res, 403, {
            error: 'Valid 6-digit RFC 6238 2FA TOTP code is required to toggle Emergency Freeze',
          });
        }
        const active = Boolean(body.active);
        store.data.meta.emergencyFreeze = active;
        store.data.meta.freezeReason = active
          ? String(body.reason || 'Offshore OT Emergency Kill-Switch activated').slice(0, 240)
          : null;
        store.data.meta.freezeActivatedAt = active ? new Date().toISOString() : null;

        recordEvent(
          body.actor || 'oim-ciso',
          active ? 'EMERGENCY_FREEZE_ACTIVATED' : 'EMERGENCY_FREEZE_LIFTED',
          'global',
          { active, reason: store.data.meta.freezeReason },
          'emergency.freeze',
          active ? 'emergency.freeze.activated' : 'emergency.freeze.lifted'
        );

        return sendJson(res, 200, {
          emergencyFreeze: store.data.meta.emergencyFreeze,
          freezeReason: store.data.meta.freezeReason,
          freezeActivatedAt: store.data.meta.freezeActivatedAt,
        });
      }

      // Exact BigInt Offshore Well-Control / Kick / H2S / FPSO IGS Telemetry
      if (method === 'POST' && pathname === '/api/v1/telemetry/offshore') {
        const body = await readJsonBody(req);
        const facilityId = body.facilityId || store.data.facilities[0]?.id;
        const facility = store.data.facilities.find((f) => f.id === facilityId);
        if (!facility) return sendJson(res, 404, { error: 'Offshore facility not found' });

        const result = evaluateOffshoreTelemetry(body);
        const cert = signCertificate(
          'RGCR1',
          {
            facilityId: facility.id,
            status: result.status,
            anomalyCodes: result.anomalies.map((a) => a.code),
            dailyRevenueUsdCents: result.cargoEconomics.dailyRevenueUsdCents,
          },
          store.getActiveSigningKey()
        );
        const run = {
          id: generateId('tel'),
          facilityId: facility.id,
          result,
          certToken: cert.token,
          jti: cert.jti,
          createdAt: result.evaluatedAt,
        };
        store.data.telemetryRuns.push(run);

        recordEvent(
          body.actor,
          result.status === 'NOMINAL' ? 'TELEMETRY_NOMINAL' : 'TELEMETRY_ANOMALY',
          facility.id,
          { runId: run.id, status: result.status, anomalies: result.anomalies.map((a) => a.code) },
          'telemetry.offshore',
          result.status === 'NOMINAL' ? null : 'telemetry.anomaly'
        );

        return sendJson(res, 200, { run, result, certificate: cert });
      }

      // Incidents List & Logging
      if (method === 'GET' && pathname === '/api/v1/incidents') {
        return sendJson(res, 200, {
          incidents: store.data.incidents,
          total: store.data.incidents.length,
        });
      }

      if (method === 'POST' && pathname === '/api/v1/incidents') {
        const body = await readJsonBody(req);
        const facilityId = body.facilityId || store.data.facilities[0]?.id;
        const facility = store.data.facilities.find((f) => f.id === facilityId);
        if (!facility) return sendJson(res, 404, { error: 'Offshore facility not found' });
        if (!body.title || typeof body.title !== 'string') {
          return sendJson(res, 400, { error: 'Incident title is required' });
        }

        const evaluation = evaluateOffshoreIncident(body);
        const incident = {
          id: generateId('inc'),
          facilityId: facility.id,
          title: body.title.trim().slice(0, 180),
          description: String(body.description || '').slice(0, 1000),
          severity: evaluation.severity,
          detectedAt: body.detectedAt || new Date().toISOString(),
          evaluation,
          createdAt: new Date().toISOString(),
        };

        const cert = signCertificate(
          'RGIN1',
          {
            incidentId: incident.id,
            facilityId: facility.id,
            severity: incident.severity,
            totalUsdCents: evaluation.financialExposure.totalUsdCents,
            totalEurCents: evaluation.financialExposure.totalEurCents,
          },
          store.getActiveSigningKey()
        );
        incident.certToken = cert.token;
        store.data.incidents.push(incident);

        recordEvent(
          body.actor,
          'OFFSHORE_INCIDENT_RECORDED',
          facility.id,
          {
            incidentId: incident.id,
            severity: incident.severity,
            totalUsd: evaluation.financialExposure.totalUsdFormatted,
          },
          'incident.recorded',
          'incident.recorded'
        );

        return sendJson(res, 201, { incident, evaluation, certificate: cert });
      }

      // 18-Control Matrix Evaluation & Patch
      const controlsGetMatch = pathname.match(/^\/api\/v1\/controls\/([^/]+)$/);
      if (method === 'GET' && controlsGetMatch) {
        const facilityId = decodeURIComponent(controlsGetMatch[1]);
        const facility = store.data.facilities.find((f) => f.id === facilityId);
        if (!facility) return sendJson(res, 404, { error: 'Offshore facility not found' });
        const posture = evaluateCompliancePosture(facility, store.data.waivers);
        return sendJson(res, 200, { facilityId: facility.id, posture });
      }

      const controlPatchMatch = pathname.match(/^\/api\/v1\/controls\/([^/]+)\/([^/]+)$/);
      if (method === 'PATCH' && controlPatchMatch) {
        const facilityId = decodeURIComponent(controlPatchMatch[1]);
        const controlId = decodeURIComponent(controlPatchMatch[2]).toUpperCase();
        const facility = store.data.facilities.find((f) => f.id === facilityId);
        if (!facility) return sendJson(res, 404, { error: 'Offshore facility not found' });
        if (!CONTROL_CATALOG.some((c) => c.id === controlId)) {
          return sendJson(res, 404, { error: `Unknown control ID: ${controlId}` });
        }

        const body = await readJsonBody(req);
        const status = String(body.status || '').toUpperCase();
        if (status !== 'PASS' && status !== 'FAIL') {
          return sendJson(res, 400, { error: 'Control status must be PASS or FAIL' });
        }

        let state = facility.controls.find((c) => c.controlId === controlId);
        if (!state) {
          state = { controlId, status, updatedAt: new Date().toISOString(), notes: '' };
          facility.controls.push(state);
        } else {
          state.status = status;
          state.updatedAt = new Date().toISOString();
        }
        if (body.notes !== undefined) {
          state.notes = String(body.notes).slice(0, 300);
        }

        const posture = evaluateCompliancePosture(facility, store.data.waivers);
        recordEvent(
          body.actor,
          'CONTROL_UPDATED',
          facility.id,
          { controlId, status, scorePct: posture.scorePct },
          'control.updated',
          status === 'FAIL' ? 'control.regressed' : null
        );

        return sendJson(res, 200, { facilityId: facility.id, controlId, posture });
      }

      // Dual-Control 2FA Waivers (HTTP 403 on RIG-01..RIG-04)
      if (method === 'GET' && pathname === '/api/v1/waivers') {
        return sendJson(res, 200, { waivers: store.data.waivers, total: store.data.waivers.length });
      }

      if (method === 'POST' && pathname === '/api/v1/waivers') {
        const body = await readJsonBody(req);
        const facilityId = body.facilityId;
        const controlId = String(body.controlId || '').toUpperCase();

        if (!CONTROL_CATALOG.some((c) => c.id === controlId)) {
          return sendJson(res, 400, { error: `Unknown controlId: ${controlId}` });
        }
        if (NON_WAIVABLE_CONTROL_IDS.includes(controlId)) {
          return sendJson(res, 403, {
            error: `Control ${controlId} is a NON-WAIVABLE Life-Safety Invariant (RIG-01..RIG-04) and cannot be waived`,
            nonWaivable: true,
          });
        }
        if (!verifyTotp(store.data.meta.totpSecret, body.totpCode)) {
          return sendJson(res, 403, {
            error: 'Valid 6-digit RFC 6238 2FA TOTP code is required for Dual-Control Waiver issuance',
          });
        }
        const facility = store.data.facilities.find((f) => f.id === facilityId);
        if (!facility) return sendJson(res, 404, { error: 'Offshore facility not found' });

        const durationDays = Math.min(90, Math.max(1, Math.round(Number(body.durationDays || 30))));
        const expiresAt = new Date(Date.now() + durationDays * 86400000).toISOString();
        const waiver = {
          id: generateId('waiv'),
          facilityId: facility.id,
          controlId,
          status: 'ACTIVE',
          justification: String(body.justification || 'Time-boxed offshore compensating control').slice(0, 400),
          approvedBy: String(body.approvedBy || 'OIM + CISO Dual-2FA').slice(0, 120),
          createdAt: new Date().toISOString(),
          expiresAt,
          certToken: null,
        };

        const cert = signCertificate(
          'RGWV1',
          {
            waiverId: waiver.id,
            facilityId: facility.id,
            controlId,
            expiresAt,
          },
          store.getActiveSigningKey()
        );
        waiver.certToken = cert.token;
        store.data.waivers.push(waiver);

        const posture = evaluateCompliancePosture(facility, store.data.waivers);
        recordEvent(
          body.actor || 'oim-ciso',
          'WAIVER_ISSUED',
          facility.id,
          { waiverId: waiver.id, controlId, expiresAt },
          'waiver.issued',
          'waiver.issued'
        );

        return sendJson(res, 201, { waiver, posture, certificate: cert });
      }

      // Contractors / BOP OEM / Subsea Integrator Attestations
      if (method === 'GET' && pathname === '/api/v1/vendors') {
        return sendJson(res, 200, { vendors: store.data.vendors, total: store.data.vendors.length });
      }

      if (method === 'POST' && pathname === '/api/v1/vendors') {
        const body = await readJsonBody(req);
        if (!body.name || typeof body.name !== 'string') {
          return sendJson(res, 400, { error: 'Vendor / Contractor name is required' });
        }
        const vendor = {
          id: generateId('vnd'),
          name: body.name.trim().slice(0, 140),
          category: String(body.category || 'DRILLING_CONTRACTOR').toUpperCase(),
          facilityId: body.facilityId || store.data.facilities[0]?.id || 'global',
          iec62443Certified: Boolean(body.iec62443Certified),
          lastAuditAt: body.lastAuditAt || new Date().toISOString(),
          certToken: null,
        };
        const cert = signCertificate(
          'RGVN1',
          {
            vendorId: vendor.id,
            name: vendor.name,
            category: vendor.category,
            facilityId: vendor.facilityId,
            iec62443Certified: vendor.iec62443Certified,
          },
          store.getActiveSigningKey()
        );
        vendor.certToken = cert.token;
        store.data.vendors.push(vendor);

        recordEvent(
          body.actor,
          'VENDOR_ATTESTED',
          vendor.facilityId,
          { vendorId: vendor.id, name: vendor.name, iec62443Certified: vendor.iec62443Certified },
          'vendor.attested',
          null
        );

        return sendJson(res, 201, { vendor, certificate: cert });
      }

      // 15-Year AES-256-GCM Live-Metadata AAD Evidence Vault
      if (method === 'GET' && pathname === '/api/v1/vault/evidence') {
        const facilityFilter = parsedUrl.searchParams.get('facilityId');
        const records = store.data.vaultEvidence
          .filter((e) => !facilityFilter || e.facilityId === facilityFilter)
          .map(sanitizeEvidenceSummary);
        const keks = store.data.vaultKeks.map((k) => ({
          id: k.id,
          version: k.version,
          status: k.status,
          createdAt: k.createdAt,
        }));
        return sendJson(res, 200, { evidence: records, total: records.length, keks });
      }

      if (method === 'POST' && pathname === '/api/v1/vault/evidence') {
        const body = await readJsonBody(req);
        if (body.content === undefined) {
          return sendJson(res, 400, { error: 'Evidence content is required' });
        }
        const summary = sealEvidence(store.data, body);
        recordEvent(
          body.actor,
          'VAULT_EVIDENCE_SEALED',
          summary.facilityId,
          { evidenceId: summary.id, category: summary.category, retentionDays: summary.retentionDays },
          'vault.sealed',
          null
        );
        return sendJson(res, 201, { evidence: summary });
      }

      const unsealMatch = pathname.match(/^\/api\/v1\/vault\/evidence\/([^/]+)\/unseal$/);
      if (method === 'GET' && unsealMatch) {
        const evidenceId = decodeURIComponent(unsealMatch[1]);
        const result = unsealEvidence(store.data, evidenceId);
        if (!result.found) return sendJson(res, 404, { error: result.error });
        if (result.shredded) return sendJson(res, 410, { error: result.error, shredded: true });
        if (result.tamperDetected) {
          recordEvent(
            'auditor',
            'VAULT_AAD_TAMPER_DETECTED',
            'global',
            { evidenceId },
            'vault.tamper',
            'vault.tamper'
          );
          return sendJson(res, 409, {
            verifiedAad: false,
            tamperDetected: true,
            error: result.error,
          });
        }
        return sendJson(res, 200, result);
      }

      const legalHoldMatch = pathname.match(/^\/api\/v1\/vault\/evidence\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && legalHoldMatch) {
        const evidenceId = decodeURIComponent(legalHoldMatch[1]);
        const body = await readJsonBody(req);
        const result = setEvidenceLegalHold(store.data, evidenceId, Boolean(body.legalHold));
        if (!result.ok) return sendJson(res, result.status, { error: result.error });
        recordEvent(
          body.actor,
          'VAULT_LEGAL_HOLD_UPDATED',
          result.evidence.facilityId,
          { evidenceId, legalHold: result.evidence.legalHold },
          'vault.legal_hold',
          null
        );
        return sendJson(res, 200, { evidence: result.evidence });
      }

      const shredMatch = pathname.match(/^\/api\/v1\/vault\/evidence\/([^/]+)\/shred$/);
      if (method === 'POST' && shredMatch) {
        const evidenceId = decodeURIComponent(shredMatch[1]);
        const body = await readJsonBody(req);
        if (!verifyTotp(store.data.meta.totpSecret, body.totpCode)) {
          return sendJson(res, 403, {
            error: 'Valid 6-digit RFC 6238 2FA TOTP code is required to cryptographically shred evidence',
          });
        }
        const result = shredEvidence(store.data, evidenceId);
        if (!result.ok) return sendJson(res, result.status, { error: result.error });
        recordEvent(
          body.actor || 'dpo-ciso',
          'VAULT_EVIDENCE_SHREDDED',
          result.evidence.facilityId,
          { evidenceId },
          'vault.shredded',
          'vault.shredded'
        );
        return sendJson(res, 200, { evidence: result.evidence });
      }

      if (method === 'POST' && pathname === '/api/v1/vault/rotate-kek') {
        const body = await readJsonBody(req);
        const rotation = rotateVaultKek(store.data);
        recordEvent(
          body.actor || 'admin',
          'VAULT_KEK_ROTATED',
          'global',
          rotation,
          'vault.kek_rotated',
          null
        );
        return sendJson(res, 200, rotation);
      }

      // Ed25519 JWKS Key Rotation
      if (method === 'POST' && pathname === '/api/v1/keys/rotate') {
        const body = await readJsonBody(req);
        for (const k of store.data.signingKeys) {
          if (k.status === 'active') k.status = 'retired';
        }
        const nextKey = generateEd25519KeyRecord('rgsf');
        store.data.signingKeys.push(nextKey);
        recordEvent(
          body.actor || 'admin',
          'SIGNING_KEY_ROTATED',
          'global',
          { activeKid: nextKey.kid, totalKeysInJwks: store.data.signingKeys.length },
          'keys.rotated',
          null
        );
        return sendJson(res, 200, {
          activeKid: nextKey.kid,
          totalKeys: store.data.signingKeys.length,
          jwks: store.getJwks(),
        });
      }

      // Regulator Portal Token Issuance & Revocation
      if (method === 'GET' && pathname === '/api/v1/portal/tokens') {
        const tokens = store.data.portalTokens.map((t) => ({
          id: t.id,
          facilityId: t.facilityId,
          regulatorName: t.regulatorName,
          jti: t.jti,
          revoked: Boolean(t.revoked),
          createdAt: t.createdAt,
          expiresAt: t.expiresAt,
        }));
        return sendJson(res, 200, { portalTokens: tokens });
      }

      if (method === 'POST' && pathname === '/api/v1/portal/tokens') {
        const body = await readJsonBody(req);
        const facility = store.data.facilities.find((f) => f.id === body.facilityId);
        if (!facility) return sendJson(res, 404, { error: 'Offshore facility not found' });
        const pin = String(body.pin || '').trim();
        if (!/^\d{6}$/.test(pin)) {
          return sendJson(res, 400, { error: 'A 6-digit numeric PIN is required for regulator portal tokens' });
        }
        const durationDays = Math.min(90, Math.max(1, Math.round(Number(body.durationDays || 14))));
        const expiresAt = new Date(Date.now() + durationDays * 86400000).toISOString();
        const portalId = generateId('ptl');
        const regulatorName = String(body.regulatorName || 'BSEE / Havtil / UK HSE Inspector').slice(0, 120);
        const cert = signCertificate(
          'RGPT1',
          { portalId, facilityId: facility.id, regulatorName, expiresAt },
          store.getActiveSigningKey()
        );
        const rec = {
          id: portalId,
          facilityId: facility.id,
          regulatorName,
          pinHash: hashPin(pin),
          jti: cert.jti,
          token: cert.token,
          revoked: false,
          createdAt: new Date().toISOString(),
          expiresAt,
        };
        store.data.portalTokens.push(rec);

        recordEvent(
          body.actor,
          'PORTAL_TOKEN_ISSUED',
          facility.id,
          { portalId, regulatorName, jti: cert.jti },
          'portal.issued',
          null
        );

        return sendJson(res, 201, {
          portalId,
          facilityId: facility.id,
          regulatorName,
          expiresAt,
          jti: cert.jti,
          token: cert.token,
        });
      }

      const revokePortalMatch = pathname.match(/^\/api\/v1\/portal\/tokens\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokePortalMatch) {
        const portalId = decodeURIComponent(revokePortalMatch[1]);
        const rec = store.data.portalTokens.find((p) => p.id === portalId);
        if (!rec) return sendJson(res, 404, { error: 'Portal token not found' });
        rec.revoked = true;
        if (rec.jti && !store.data.revokedJtis.includes(rec.jti)) {
          store.data.revokedJtis.push(rec.jti);
        }
        recordEvent(
          'admin',
          'PORTAL_TOKEN_REVOKED',
          rec.facilityId,
          { portalId, jti: rec.jti },
          'portal.revoked',
          null
        );
        return sendJson(res, 200, { portalId, revoked: true, jti: rec.jti });
      }

      // Executive Regulatory Audit Pack (RGPA1)
      const auditPackMatch = pathname.match(/^\/api\/v1\/audit-pack\/([^/]+)$/);
      if (method === 'POST' && auditPackMatch) {
        const facilityId = decodeURIComponent(auditPackMatch[1]);
        const facility = store.data.facilities.find((f) => f.id === facilityId);
        if (!facility) return sendJson(res, 404, { error: 'Offshore facility not found' });

        const posture = evaluateCompliancePosture(facility, store.data.waivers);
        const auditVerification = verifyAuditChain(store.data.auditChain);
        const evidenceSummaries = store.data.vaultEvidence
          .filter((e) => e.facilityId === facility.id && !e.shredded)
          .map(sanitizeEvidenceSummary);
        const incidents = store.data.incidents.filter((i) => i.facilityId === facility.id);

        const auditPack = {
          packId: generateId('pack'),
          generatedAt: new Date().toISOString(),
          facility: {
            id: facility.id,
            name: facility.name,
            facilityType: facility.facilityType,
            jurisdiction: facility.jurisdiction,
            identifiers: facility.identifiers,
            classification: facility.classification,
          },
          posture,
          auditChainVerification: auditVerification,
          sealedEvidenceCount: evidenceSummaries.length,
          incidentCount: incidents.length,
          safetyGateRunsCount: store.data.safetyGateRuns.filter((r) => r.facilityId === facility.id).length,
          firmwareGateRunsCount: store.data.firmwareGates.filter((r) => r.facilityId === facility.id).length,
          telemetryRunsCount: store.data.telemetryRuns.filter((r) => r.facilityId === facility.id).length,
        };

        const cert = signCertificate(
          'RGPA1',
          {
            packId: auditPack.packId,
            facilityId: facility.id,
            scorePct: posture.scorePct,
            auditRegressionGatePassed: posture.auditRegressionGatePassed,
            auditChainHeadHash: auditVerification.headHash,
            sealedEvidenceCount: evidenceSummaries.length,
          },
          store.getActiveSigningKey()
        );

        recordEvent(
          'auditor',
          'AUDIT_PACK_SEALED',
          facility.id,
          { packId: auditPack.packId, scorePct: posture.scorePct, jti: cert.jti },
          'audit_pack.sealed',
          'audit_pack.sealed'
        );

        return sendJson(res, 200, { auditPack, certificate: cert });
      }

      // Printable A4 HTML Regulatory Dossier (Dynamic SHA-256 CSP Style Hash, zero unsafe-inline)
      const dossierMatch = pathname.match(/^\/api\/v1\/dossier\/([^/]+)$/);
      if (method === 'GET' && dossierMatch) {
        const facilityId = decodeURIComponent(dossierMatch[1]);
        const facility = store.data.facilities.find((f) => f.id === facilityId);
        if (!facility) return sendJson(res, 404, { error: 'Offshore facility not found' });
        const auditVerification = verifyAuditChain(store.data.auditChain);
        const { html, cspHeader } = renderRegulatoryDossierHtml(store.data, facility, auditVerification);
        return sendText(res, 200, 'text/html; charset=utf-8', html, {}, cspHeader);
      }

      // OWASP Formula-Neutralized UTF-8 BOM CSV Exports
      if (method === 'GET' && pathname === '/api/v1/exports/csv') {
        const exportType = (parsedUrl.searchParams.get('type') || 'facilities').toLowerCase();
        let csv = '';
        let filename = `rigsecforge-${exportType}.csv`;
        if (exportType === 'facilities') {
          csv = exportFacilitiesCsv(store.data.facilities);
        } else if (exportType === 'controls') {
          const facilityId = parsedUrl.searchParams.get('facilityId') || store.data.facilities[0]?.id;
          const facility = store.data.facilities.find((f) => f.id === facilityId);
          if (!facility) return sendJson(res, 404, { error: 'Offshore facility not found' });
          csv = exportControlsCsv(facility, store.data.waivers);
          filename = `rigsecforge-controls-${facility.id}.csv`;
        } else if (exportType === 'incidents') {
          csv = exportIncidentsCsv(store.data.incidents);
        } else if (exportType === 'audit') {
          csv = exportAuditChainCsv(store.data.auditChain);
        } else {
          return sendJson(res, 400, {
            error: 'Invalid CSV export type (expected facilities, controls, incidents, or audit)',
          });
        }
        return sendText(
          res,
          200,
          'text/csv; charset=utf-8',
          csv,
          { 'Content-Disposition': `attachment; filename="${filename}"` },
          "default-src 'none'"
        );
      }

      // Tamper-Evident Audit Chain Verification
      if (method === 'GET' && pathname === '/api/v1/audit-chain') {
        const verification = verifyAuditChain(store.data.auditChain);
        return sendJson(res, 200, { verification, entries: store.data.auditChain });
      }

      // SSRF-Hardened Dual-Secret Webhooks (Redacted GET)
      if (method === 'GET' && pathname === '/api/v1/webhooks') {
        return sendJson(res, 200, {
          webhooks: store.data.webhooks.map(sanitizeWebhook),
          deliveries: store.data.webhookDeliveries,
        });
      }

      if (method === 'POST' && pathname === '/api/v1/webhooks') {
        const body = await readJsonBody(req);
        const result = registerWebhook(store.data, body);
        if (!result.ok) return sendJson(res, result.status, { error: result.error });
        recordEvent(
          body.actor,
          'WEBHOOK_REGISTERED',
          'global',
          { webhookId: result.webhook.id, url: result.webhook.url },
          'webhook.registered',
          null
        );
        return sendJson(res, 201, {
          webhook: result.webhook,
          initialSecretOneTime: result.initialSecretOneTime,
        });
      }

      const rotateWebhookMatch = pathname.match(/^\/api\/v1\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && rotateWebhookMatch) {
        const webhookId = decodeURIComponent(rotateWebhookMatch[1]);
        const result = rotateWebhookSecret(store.data, webhookId);
        if (!result.ok) return sendJson(res, result.status, { error: result.error });
        recordEvent(
          'admin',
          'WEBHOOK_SECRET_ROTATED',
          'global',
          { webhookId },
          'webhook.rotated',
          null
        );
        return sendJson(res, 200, {
          webhook: result.webhook,
          newPrimarySecretOneTime: result.newPrimarySecretOneTime,
        });
      }

      if (method === 'POST' && pathname === '/api/v1/webhooks/test-dispatch') {
        const body = await readJsonBody(req);
        const eventType = String(body.event || 'test.ping');
        const deliveries = recordSimulatedWebhookDispatch(store.data, eventType, body.payload || { ok: true });
        store.save();
        return sendJson(res, 200, { event: eventType, deliveries });
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      const status = err.statusCode || 500;
      return sendJson(res, status, { error: err.message || 'Internal server error' });
    }
  });

  return {
    server,
    store,
    sseHub,
    apiKey,
    start(port = 4134, host = '127.0.0.1') {
      return new Promise((resolve) => {
        server.listen(port, host, () => {
          const addr = server.address();
          resolve({ host, port: addr.port, baseUrl: `http://${host}:${addr.port}` });
        });
      });
    },
    stop() {
      return new Promise((resolve) => {
        sseHub.closeAll();
        server.close(() => resolve());
      });
    },
  };
}

// Direct CLI entrypoint guard
const isDirectEntry =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);

if (isDirectEntry) {
  const port = Number(process.env.PORT || 4134);
  const host = process.env.HOST || '0.0.0.0';
  const dataFilePath = process.env.RIGSECFORGE_DATA_FILE || path.resolve(__dirname, '../data/rigsecforge.json');
  const app = createRigSecForgeServer({ dataFilePath });
  app.start(port, host).then(({ baseUrl }) => {
    console.log(`RigSecForge v1.0.0 listening on ${baseUrl}`);
  });
}
