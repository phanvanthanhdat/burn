import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createStore } from './store.js';
import { seedInitialState } from './seed.js';
import {
  generateId,
  hashPin,
  verifyPin,
  signCertificate,
  verifyCertificate,
  verifyTotp,
  verifyAuditChain,
  timingSafeEqualStr,
} from './security.js';
import {
  validateNidId,
  validateFercProjectNumber,
  validateIcoldId,
  validateEic,
  validateEiaPlantCode,
  validateHydroAssetId,
  classifyDamRegulatoryScope,
  evaluateSpillwaySafetyGate,
  evaluateFirmwareRelease,
  evaluateTelemetryBatch,
  computeIncidentClocksAndExposure,
} from './hydrosec-engine.js';
import {
  HYDRO_CONTROL_CATALOG,
  NON_WAIVABLE_CONTROLS,
  getControlById,
  evaluateCompliancePosture,
} from './compliance-engine.js';
import {
  sealEvidence,
  unsealEvidence,
  updateEvidenceLegalHold,
  rotateVaultKek,
  shredEvidence,
  sanitizeEvidenceMetadata,
} from './vault-engine.js';
import {
  registerWebhook,
  rotateWebhookSecret,
  redactWebhook,
  dispatchWebhookEvent,
} from './webhook-engine.js';
import {
  exportDamsCsv,
  exportIncidentsCsv,
  exportControlsCsv,
  buildPrintableDossierHtml,
} from './exporters.js';
import { buildOpenApiSpec } from './openapi.js';
import { createSseHub } from './sse-hub.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

const STRICT_UI_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'";

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
};

function setSecurityHeaders(res, csp = STRICT_UI_CSP) {
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('x-frame-options', 'DENY');
  res.setHeader('referrer-policy', 'no-referrer');
  res.setHeader('permissions-policy', 'geolocation=(), microphone=(), camera=()');
  res.setHeader('content-security-policy', csp);
}

function sendJson(res, statusCode, payload) {
  setSecurityHeaders(res);
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  });
  res.end(body);
}

function sendText(res, statusCode, contentType, body, extraHeaders = {}, csp = STRICT_UI_CSP) {
  setSecurityHeaders(res, csp);
  res.writeHead(statusCode, { 'content-type': contentType, ...extraHeaders });
  res.end(body);
}

async function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('INVALID_JSON'));
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, fileName) {
  const safeName = path.basename(fileName);
  const fullPath = path.join(PUBLIC_DIR, safeName);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
    return sendJson(res, 404, { error: 'Static asset not found' });
  }
  const ext = path.extname(safeName).toLowerCase();
  const mime = MIME_TYPES[ext] || 'application/octet-stream';
  const content = fs.readFileSync(fullPath);
  setSecurityHeaders(res);
  res.writeHead(200, { 'content-type': mime, 'cache-control': 'no-cache' });
  res.end(content);
}

export function createHydroSecServer({
  dataFile = null,
  apiKey = process.env.HYDROSECFORGE_API_KEY || 'hsf-dev-key-2026',
  allowLoopbackWebhooksForTest = false,
  dryRunWebhooks = false,
} = {}) {
  const store = createStore({ dataFile, seedFn: seedInitialState });
  const sseHub = createSseHub();

  function isAuthorized(req) {
    const provided = req.headers['x-api-key'] || '';
    if (!apiKey) return true;
    return timingSafeEqualStr(String(provided), String(apiKey));
  }

  function actorFrom(req, fallback = 'operator') {
    const raw = req.headers['x-actor'];
    return typeof raw === 'string' && raw.trim() ? raw.trim().slice(0, 80) : fallback;
  }

  async function notifyEvent(eventType, payload) {
    sseHub.broadcast(eventType, payload);
    await dispatchWebhookEvent(store.getState(), eventType, payload, { dryRun: dryRunWebhooks });
  }

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
      const pathname = urlObj.pathname;
      const method = (req.method || 'GET').toUpperCase();

      // Static UI & Portal & Widget routes (public)
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStaticFile(res, 'portal.html');
      }
      if (method === 'GET' && ['/styles.css', '/app.js', '/portal.js', '/widget.js'].includes(pathname)) {
        return serveStaticFile(res, pathname.slice(1));
      }

      // Public Cryptographic Discovery, Health, OpenAPI & Widget Summary
      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, store.getJwks());
      }
      if (method === 'GET' && pathname === '/api/health') {
        const st = store.getState();
        const audit = verifyAuditChain(st.auditLedger);
        return sendJson(res, 200, {
          status: 'ok',
          product: 'HydroSecForge',
          version: '1.0.0',
          damsCount: st.dams.length,
          emergencyFreeze: st.emergencyFreeze,
          auditChainValid: audit.valid,
          auditEntries: audit.length,
          sseClients: sseHub.clientCount(),
          timestamp: new Date().toISOString(),
        });
      }
      if (method === 'GET' && pathname === '/api/openapi.json') {
        return sendJson(res, 200, buildOpenApiSpec(req.headers.host));
      }
      if (method === 'GET' && pathname === '/api/public/trust-badge') {
        const st = store.getState();
        const damId = urlObj.searchParams.get('damId') || st.dams[0]?.id;
        const dam = st.dams.find((d) => d.id === damId);
        if (!dam) return sendJson(res, 404, { error: 'Dam not found' });
        const posture = evaluateCompliancePosture(dam.id, st.controlAssessments, st.waivers);
        const audit = verifyAuditChain(st.auditLedger);
        return sendJson(res, 200, {
          product: 'HydroSecForge',
          damId: dam.id,
          damName: dam.name,
          jurisdiction: dam.jurisdiction,
          hazardPotential: dam.hazardPotential,
          postureVerdict: posture.postureVerdict,
          scorePercent: posture.scorePercent,
          auditChainValid: audit.valid,
          emergencyFreezeActive: st.emergencyFreeze.active,
          jwksPath: '/.well-known/jwks.json',
        });
      }

      // Public Portal Login & Token-Scoped Zero-Leakage Regulator View
      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const st = store.getState();
        const session = st.portalSessions.find((s) => s.id === body.sessionId);
        if (!session || session.revoked) {
          return sendJson(res, 401, { error: 'Invalid or revoked portal session' });
        }
        if (new Date(session.expiresAt).getTime() < Date.now()) {
          return sendJson(res, 401, { error: 'Portal session expired' });
        }
        if (!verifyPin(body.pin || '', session.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid portal PIN' });
        }
        const cert = signCertificate(
          'HYPT1',
          {
            sessionId: session.id,
            damId: session.damId,
            regulatorName: session.regulatorName,
            role: session.role,
            expiresAt: session.expiresAt,
          },
          store.getActiveSigningKey(),
        );
        session.lastIssuedJti = cert.jti;
        store.recordCertificate(cert);
        store.appendAudit('PORTAL_LOGIN_GRANTED', session.regulatorName, session.damId, {
          sessionId: session.id,
          jti: cert.jti,
        });
        store.persist();
        return sendJson(res, 200, {
          token: cert.token,
          jti: cert.jti,
          expiresAt: session.expiresAt,
          damId: session.damId,
        });
      }

      if (method === 'GET' && pathname === '/api/portal/view') {
        const portalToken = req.headers['x-portal-token'] || urlObj.searchParams.get('token') || '';
        const st = store.getState();
        const verification = verifyCertificate(String(portalToken), st.signingKeys, {
          expectedPrefix: 'HYPT1',
          revokedJtis: store.getRevokedJtiSet(),
        });
        if (!verification.valid) {
          return sendJson(res, 401, { error: verification.error, revoked: Boolean(verification.revoked) });
        }
        const { damId, regulatorName, role, sessionId } = verification.payload;
        const dam = st.dams.find((d) => d.id === damId);
        if (!dam) return sendJson(res, 404, { error: 'Scoped hydro facility not found' });

        const posture = evaluateCompliancePosture(dam.id, st.controlAssessments, st.waivers);
        const latestSafety = [...st.safetyEvaluations].reverse().find((s) => s.damId === dam.id) || null;
        const latestTelemetry = [...st.telemetryBatches].reverse().find((t) => t.damId === dam.id) || null;
        const evidenceList = st.evidenceVault
          .filter((e) => e.damId === dam.id && e.status === 'SEALED')
          .map((e) => ({
            id: e.id,
            title: e.title,
            category: e.category,
            contentSha256: e.contentSha256,
            retentionUntil: e.retentionUntil,
            legalHold: e.legalHold,
            certificate: e.certificate,
          }));
        const audit = verifyAuditChain(st.auditLedger);

        // ZERO-LEAKAGE GUARANTEE: Never return totpSecret, vaultKeks, privatePem, webhook secrets, or other dams!
        return sendJson(res, 200, {
          portalSession: { sessionId, regulatorName, role, jti: verification.jti },
          dam: {
            id: dam.id,
            name: dam.name,
            operator: dam.operator,
            jurisdiction: dam.jurisdiction,
            nidId: dam.nidId,
            fercProjectNumber: dam.fercProjectNumber,
            icoldId: dam.icoldId,
            eicCode: dam.eicCode,
            installedCapacityMw: dam.installedCapacityMw,
            damHeightMeters: dam.damHeightMeters,
            grossHeadMeters: dam.grossHeadMeters,
            hazardPotential: dam.hazardPotential,
            isPumpedStorage: dam.isPumpedStorage,
            regulatoryScope: dam.regulatoryScope,
            scopeCertificate: dam.scopeCertificate,
          },
          posture,
          latestSafety: latestSafety
            ? {
                id: latestSafety.id,
                verdict: latestSafety.verdict,
                safetyScore: latestSafety.safetyScore,
                hardBlocks: latestSafety.hardBlocks,
                certificate: latestSafety.certificate,
                evaluatedAt: latestSafety.evaluatedAt,
              }
            : null,
          latestTelemetry: latestTelemetry
            ? {
                id: latestTelemetry.id,
                verdict: latestTelemetry.verdict,
                physics: latestTelemetry.physics,
                anomalies: latestTelemetry.anomalies,
                certificate: latestTelemetry.certificate,
                evaluatedAt: latestTelemetry.evaluatedAt,
              }
            : null,
          evidenceSummary: evidenceList,
          auditChain: { valid: audit.valid, length: audit.length, headHash: audit.headHash },
          jwksEndpoint: '/.well-known/jwks.json',
        });
      }

      // Public Certificate Offline Verify helper
      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const st = store.getState();
        const result = verifyCertificate(body.token, st.signingKeys, {
          expectedPrefix: body.expectedPrefix,
          revokedJtis: store.getRevokedJtiSet(),
        });
        return sendJson(res, result.valid ? 200 : 400, result);
      }

      // All other /api/* endpoints require API Key auth
      if (pathname.startsWith('/api/')) {
        if (!isAuthorized(req)) {
          return sendJson(res, 401, { error: 'Unauthorized: invalid or missing x-api-key header' });
        }
      }

      // Real-time SSE stream
      if (method === 'GET' && pathname === '/api/events/stream') {
        return sseHub.subscribe(req, res);
      }

      // Domain Identifiers Validator endpoint
      if (method === 'POST' && pathname === '/api/validators/check') {
        const body = await readJsonBody(req);
        const results = {};
        if (body.nidId !== undefined) results.nidId = validateNidId(body.nidId);
        if (body.fercProjectNumber !== undefined) results.fercProjectNumber = validateFercProjectNumber(body.fercProjectNumber);
        if (body.icoldId !== undefined) results.icoldId = validateIcoldId(body.icoldId);
        if (body.eicCode !== undefined) results.eicCode = validateEic(body.eicCode);
        if (body.eiaPlantCode !== undefined) results.eiaPlantCode = validateEiaPlantCode(body.eiaPlantCode);
        if (body.hydroAssetId !== undefined) results.hydroAssetId = validateHydroAssetId(body.hydroAssetId);
        const allValid = Object.values(results).every((r) => r.valid);
        return sendJson(res, 200, { allValid, results });
      }

      // List / Create Hydro Dams
      if (method === 'GET' && pathname === '/api/dams') {
        const st = store.getState();
        return sendJson(res, 200, { dams: st.dams, count: st.dams.length });
      }

      if (method === 'POST' && pathname === '/api/dams') {
        const body = await readJsonBody(req);
        if (!body.name || !String(body.name).trim()) {
          return sendJson(res, 400, { error: 'Dam name is required' });
        }
        if (body.nidId) {
          const v = validateNidId(body.nidId);
          if (!v.valid) return sendJson(res, 400, { error: `Invalid NIDID: ${v.reason}` });
        }
        if (body.fercProjectNumber) {
          const v = validateFercProjectNumber(body.fercProjectNumber);
          if (!v.valid) return sendJson(res, 400, { error: `Invalid FERC Project Number: ${v.reason}` });
        }
        if (body.icoldId) {
          const v = validateIcoldId(body.icoldId);
          if (!v.valid) return sendJson(res, 400, { error: `Invalid ICOLD ID: ${v.reason}` });
        }
        if (body.eicCode) {
          const v = validateEic(body.eicCode);
          if (!v.valid) return sendJson(res, 400, { error: `Invalid ENTSO-E EIC: ${v.reason}` });
        }
        if (body.eiaPlantCode) {
          const v = validateEiaPlantCode(body.eiaPlantCode);
          if (!v.valid) return sendJson(res, 400, { error: `Invalid EIA Plant Code: ${v.reason}` });
        }

        const dam = {
          id: generateId('dam'),
          name: String(body.name).trim(),
          operator: String(body.operator || 'Hydro Utility Operator'),
          jurisdiction: String(body.jurisdiction || 'US_FERC').toUpperCase(),
          nidId: body.nidId ? String(body.nidId).trim().toUpperCase() : null,
          fercProjectNumber: body.fercProjectNumber ? String(body.fercProjectNumber).trim().toUpperCase() : null,
          icoldId: body.icoldId ? String(body.icoldId).trim().toUpperCase() : null,
          eicCode: body.eicCode ? String(body.eicCode).trim().toUpperCase() : null,
          eiaPlantCode: body.eiaPlantCode ? String(body.eiaPlantCode).trim() : null,
          damType: String(body.damType || 'CONCRETE_GRAVITY').toUpperCase(),
          installedCapacityMw: Number(body.installedCapacityMw || 0),
          damHeightMeters: Number(body.damHeightMeters || 0),
          grossHeadMeters: Number(body.grossHeadMeters || 0),
          reservoirCapacityMillionM3: Number(body.reservoirCapacityMillionM3 || 0),
          spillwayGateCount: Number(body.spillwayGateCount || 2),
          hazardPotential: String(body.hazardPotential || 'HIGH').toUpperCase(),
          downstreamPopulationAtRisk: Number(body.downstreamPopulationAtRisk || 0),
          isPumpedStorage: Boolean(body.isPumpedStorage),
          isBlackstartResource: Boolean(body.isBlackstartResource),
          createdAt: new Date().toISOString(),
        };
        dam.regulatoryScope = classifyDamRegulatoryScope(dam);

        const cert = signCertificate(
          'HYSC1',
          {
            damId: dam.id,
            name: dam.name,
            nidId: dam.nidId,
            fercProjectNumber: dam.fercProjectNumber,
            icoldId: dam.icoldId,
            eicCode: dam.eicCode,
            riskTier: dam.regulatoryScope.riskTier,
            mandates: dam.regulatoryScope.mandates,
          },
          store.getActiveSigningKey(),
        );
        dam.scopeCertificate = cert.token;

        const st = store.getState();
        st.dams.push(dam);
        st.controlAssessments[dam.id] = {};
        store.recordCertificate(cert);
        store.appendAudit('DAM_REGISTERED', actorFrom(req), dam.id, {
          name: dam.name,
          riskTier: dam.regulatoryScope.riskTier,
        });
        store.persist();
        await notifyEvent('dam.registered', { damId: dam.id, name: dam.name, riskTier: dam.regulatoryScope.riskTier });
        return sendJson(res, 201, { dam, certificate: cert });
      }

      // Spillway Gate, Governor & Penstock 5-Hard-Block Safety-PLC Air-Gap Gate
      const safetyMatch = pathname.match(/^\/api\/dams\/([^/]+)\/safety-gate$/);
      if (method === 'POST' && safetyMatch) {
        const damId = decodeURIComponent(safetyMatch[1]);
        const st = store.getState();
        const dam = st.dams.find((d) => d.id === damId);
        if (!dam) return sendJson(res, 404, { error: 'Dam not found' });
        const body = await readJsonBody(req);
        if (body.assetId) {
          const av = validateHydroAssetId(body.assetId);
          if (!av.valid) return sendJson(res, 400, { error: `Invalid Hydro Asset ID: ${av.reason}` });
        }
        const evaluation = evaluateSpillwaySafetyGate(dam, body);
        const cert = signCertificate(
          'HYSG1',
          {
            damId: dam.id,
            assetId: body.assetId || null,
            verdict: evaluation.verdict,
            safetyScore: evaluation.safetyScore,
            hardBlocks: evaluation.hardBlocks.map((b) => b.code),
          },
          store.getActiveSigningKey(),
        );
        const record = {
          id: generateId('sfg'),
          damId: dam.id,
          assetId: body.assetId || null,
          ...evaluation,
          certificate: cert.token,
        };
        st.safetyEvaluations.push(record);
        store.recordCertificate(cert);
        store.appendAudit('SAFETY_GATE_EVALUATED', actorFrom(req), dam.id, {
          verdict: evaluation.verdict,
          hardBlocks: evaluation.hardBlocks.map((b) => b.code),
        });
        store.persist();
        await notifyEvent('safety_gate.evaluated', { damId: dam.id, verdict: evaluation.verdict, hardBlocks: evaluation.hardBlocks.length });
        return sendJson(res, evaluation.passed ? 200 : 423, { evaluation: record, certificate: cert });
      }

      // Dam Instrumentation (DSI) & Hydraulic Power Physics Telemetry Integrity
      const telemetryMatch = pathname.match(/^\/api\/dams\/([^/]+)\/telemetry$/);
      if (method === 'POST' && telemetryMatch) {
        const damId = decodeURIComponent(telemetryMatch[1]);
        const st = store.getState();
        const dam = st.dams.find((d) => d.id === damId);
        if (!dam) return sendJson(res, 404, { error: 'Dam not found' });
        const body = await readJsonBody(req);
        const evaluation = evaluateTelemetryBatch(dam, body);
        const cert = signCertificate(
          'HYTI1',
          {
            damId: dam.id,
            verdict: evaluation.verdict,
            reportedPowerKw: evaluation.physics.reportedPowerKw,
            theoreticalMaxKw: evaluation.physics.theoreticalMaxKw,
            anomalies: evaluation.anomalies.map((a) => a.code),
          },
          store.getActiveSigningKey(),
        );
        const record = {
          id: generateId('tel'),
          damId: dam.id,
          ...evaluation,
          certificate: cert.token,
        };
        st.telemetryBatches.push(record);
        store.recordCertificate(cert);
        store.appendAudit('TELEMETRY_EVALUATED', actorFrom(req), dam.id, {
          verdict: evaluation.verdict,
          anomalies: evaluation.anomalies.map((a) => a.code),
        });
        store.persist();
        await notifyEvent('telemetry.evaluated', { damId: dam.id, verdict: evaluation.verdict, anomalies: evaluation.anomalies.length });
        return sendJson(res, evaluation.integrityVerified ? 200 : 422, { telemetry: record, certificate: cert });
      }

      // Compliance Control Assessment (HY-01 .. HY-18) with Regression Detection
      const ctrlMatch = pathname.match(/^\/api\/dams\/([^/]+)\/controls\/([^/]+)$/);
      if (method === 'PUT' && ctrlMatch) {
        const damId = decodeURIComponent(ctrlMatch[1]);
        const controlId = decodeURIComponent(ctrlMatch[2]).toUpperCase();
        const st = store.getState();
        const dam = st.dams.find((d) => d.id === damId);
        if (!dam) return sendJson(res, 404, { error: 'Dam not found' });
        const ctrl = getControlById(controlId);
        if (!ctrl) return sendJson(res, 404, { error: `Unknown control ${controlId}` });

        const body = await readJsonBody(req);
        const newStatus = String(body.status || '').toUpperCase();
        if (!['PASS', 'FAIL', 'NOT_ASSESSED'].includes(newStatus)) {
          return sendJson(res, 400, { error: 'status must be PASS, FAIL, or NOT_ASSESSED' });
        }

        if (!st.controlAssessments[dam.id]) st.controlAssessments[dam.id] = {};
        const prev = st.controlAssessments[dam.id][controlId];
        const everPassed = Boolean(prev?.everPassed) || newStatus === 'PASS';
        const regressedFromPass = Boolean(prev?.everPassed && newStatus === 'FAIL');

        st.controlAssessments[dam.id][controlId] = {
          status: newStatus,
          evidenceId: body.evidenceId || prev?.evidenceId || null,
          notes: body.notes || '',
          updatedAt: new Date().toISOString(),
          updatedBy: actorFrom(req),
          everPassed,
          regressedFromPass,
        };
        store.appendAudit('CONTROL_ASSESSED', actorFrom(req), `${dam.id}:${controlId}`, {
          status: newStatus,
          regressedFromPass,
        });
        store.persist();
        const posture = evaluateCompliancePosture(dam.id, st.controlAssessments, st.waivers);
        return sendJson(res, 200, { controlId, assessment: st.controlAssessments[dam.id][controlId], posture });
      }

      // Compensating Control Waivers (Non-Waivable Safety Invariants HY-01..HY-04 -> HTTP 403)
      const waiverMatch = pathname.match(/^\/api\/dams\/([^/]+)\/waivers$/);
      if (method === 'POST' && waiverMatch) {
        const damId = decodeURIComponent(waiverMatch[1]);
        const st = store.getState();
        const dam = st.dams.find((d) => d.id === damId);
        if (!dam) return sendJson(res, 404, { error: 'Dam not found' });
        const body = await readJsonBody(req);
        const controlId = String(body.controlId || '').toUpperCase();
        const ctrl = getControlById(controlId);
        if (!ctrl) return sendJson(res, 404, { error: `Unknown control ${controlId}` });

        if (NON_WAIVABLE_CONTROLS.has(controlId)) {
          store.appendAudit('WAIVER_REJECTED_SAFETY_INVARIANT', actorFrom(req), `${dam.id}:${controlId}`, {
            reason: 'Non-waivable hydro safety invariant',
          });
          store.persist();
          return sendJson(res, 403, {
            error: `NON_WAIVABLE_SAFETY_INVARIANT: Control ${controlId} (${ctrl.title}) cannot be waived under HydroSecForge safety policy.`,
            code: 'NON_WAIVABLE_SAFETY_INVARIANT',
          });
        }

        if (!verifyTotp(body.totpCode, st.totpSecret)) {
          return sendJson(res, 401, { error: 'Valid 2FA TOTP code is required to approve compensating waivers.' });
        }
        const durationDays = Math.min(90, Math.max(1, Number(body.durationDays || 30)));
        const expiresAt = new Date(Date.now() + durationDays * 86400000).toISOString();
        const waiver = {
          id: generateId('wav'),
          damId: dam.id,
          controlId,
          compensatingControl: String(body.compensatingControl || '').trim(),
          approvedBy: actorFrom(req, 'cdse'),
          expiresAt,
          status: 'ACTIVE',
          createdAt: new Date().toISOString(),
        };
        if (!waiver.compensatingControl) {
          return sendJson(res, 400, { error: 'compensatingControl justification is required' });
        }
        const cert = signCertificate(
          'HYWV1',
          {
            waiverId: waiver.id,
            damId: dam.id,
            controlId,
            approvedBy: waiver.approvedBy,
            expiresAt,
          },
          store.getActiveSigningKey(),
        );
        waiver.certificate = cert.token;
        st.waivers.push(waiver);
        store.recordCertificate(cert);
        store.appendAudit('WAIVER_APPROVED', waiver.approvedBy, waiver.id, { damId: dam.id, controlId, expiresAt });
        store.persist();
        return sendJson(res, 201, { waiver, certificate: cert });
      }

      // Compliance Posture & HYPA1 Attestation
      const postureMatch = pathname.match(/^\/api\/dams\/([^/]+)\/posture$/);
      if (method === 'GET' && postureMatch) {
        const damId = decodeURIComponent(postureMatch[1]);
        const st = store.getState();
        const dam = st.dams.find((d) => d.id === damId);
        if (!dam) return sendJson(res, 404, { error: 'Dam not found' });
        const posture = evaluateCompliancePosture(dam.id, st.controlAssessments, st.waivers);
        const cert = signCertificate(
          'HYPA1',
          {
            damId: dam.id,
            scorePercent: posture.scorePercent,
            postureVerdict: posture.postureVerdict,
            auditRegressionGateBlocked: posture.auditRegressionGateBlocked,
          },
          store.getActiveSigningKey(),
        );
        store.recordCertificate(cert);
        store.persist();
        return sendJson(res, 200, { posture, attestationCertificate: cert });
      }

      // Printable A4 HTML Regulatory Dossier (zero unsafe-inline, SHA-256 CSP style hash)
      const dossierMatch = pathname.match(/^\/api\/dams\/([^/]+)\/dossier$/);
      if (method === 'GET' && dossierMatch) {
        const damId = decodeURIComponent(dossierMatch[1]);
        const st = store.getState();
        const dam = st.dams.find((d) => d.id === damId);
        if (!dam) return sendJson(res, 404, { error: 'Dam not found' });
        const posture = evaluateCompliancePosture(dam.id, st.controlAssessments, st.waivers);
        const latestSafety = [...st.safetyEvaluations].reverse().find((s) => s.damId === dam.id) || null;
        const latestTelemetry = [...st.telemetryBatches].reverse().find((t) => t.damId === dam.id) || null;
        const incidents = st.incidents.filter((i) => i.damId === dam.id);
        const auditCheck = verifyAuditChain(st.auditLedger);
        const att = signCertificate(
          'HYPA1',
          { damId: dam.id, scorePercent: posture.scorePercent, postureVerdict: posture.postureVerdict },
          store.getActiveSigningKey(),
        );
        const { html, cspHeader } = buildPrintableDossierHtml({
          dam,
          posture,
          latestSafety,
          latestTelemetry,
          incidents,
          auditCheck,
          attestationToken: att.token,
        });
        return sendText(res, 200, 'text/html; charset=utf-8', html, { 'cache-control': 'no-store' }, cspHeader);
      }

      // Signed Hydro PLC / Governor Firmware OTA Release Gate
      if (method === 'GET' && pathname === '/api/firmware/releases') {
        const st = store.getState();
        return sendJson(res, 200, {
          releases: st.firmwareReleases,
          emergencyFreeze: st.emergencyFreeze,
        });
      }

      if (method === 'POST' && pathname === '/api/firmware/releases') {
        const body = await readJsonBody(req);
        const st = store.getState();
        const dam = st.dams.find((d) => d.id === body.damId);
        if (!dam) return sendJson(res, 404, { error: 'Dam not found' });
        if (body.assetId) {
          const av = validateHydroAssetId(body.assetId);
          if (!av.valid) return sendJson(res, 400, { error: `Invalid Hydro Asset ID: ${av.reason}` });
        }
        const gate = evaluateFirmwareRelease(body, {
          emergencyFreeze: st.emergencyFreeze,
          verifyTotpFn: (code) => verifyTotp(code, st.totpSecret),
        });
        const release = {
          id: generateId('fw'),
          damId: dam.id,
          assetId: body.assetId || 'UNIT-PLC-01',
          version: String(body.version || '1.0.0'),
          sha256Digest: body.sha256Digest || '',
          signatureAlgorithm: body.signatureAlgorithm || '',
          sbomFormat: body.sbomFormat || '',
          leadControlsEngineer: body.leadControlsEngineer || '',
          damSafetyOfficer: body.damSafetyOfficer || '',
          approved: gate.approved,
          verdict: gate.verdict,
          reasons: gate.reasons,
          evaluatedAt: new Date().toISOString(),
        };

        let cert = null;
        if (gate.approved) {
          cert = signCertificate(
            'HYFW1',
            {
              releaseId: release.id,
              damId: dam.id,
              assetId: release.assetId,
              version: release.version,
              sha256Digest: release.sha256Digest,
              leadControlsEngineer: release.leadControlsEngineer,
              damSafetyOfficer: release.damSafetyOfficer,
            },
            store.getActiveSigningKey(),
          );
          release.certificate = cert.token;
          store.recordCertificate(cert);
        }
        st.firmwareReleases.push(release);
        store.appendAudit('FIRMWARE_RELEASE_EVALUATED', actorFrom(req), release.id, {
          damId: dam.id,
          verdict: release.verdict,
        });
        store.persist();
        await notifyEvent('firmware.evaluated', { releaseId: release.id, damId: dam.id, verdict: release.verdict });
        return sendJson(res, gate.httpStatus, { release, certificate: cert });
      }

      // Global Hydro OT Emergency Freeze Kill-Switch (HTTP 451)
      if (method === 'POST' && pathname === '/api/emergency-freeze') {
        const body = await readJsonBody(req);
        const st = store.getState();
        const active = Boolean(body.active);
        st.emergencyFreeze = {
          active,
          reason: active ? String(body.reason || 'Emergency Hydro OT Freeze Activated') : null,
          activatedBy: actorFrom(req, 'dso'),
          activatedAt: active ? new Date().toISOString() : null,
        };
        store.appendAudit(active ? 'EMERGENCY_FREEZE_ACTIVATED' : 'EMERGENCY_FREEZE_LIFTED', actorFrom(req), 'global', {
          reason: st.emergencyFreeze.reason,
        });
        store.persist();
        await notifyEvent('emergency_freeze.changed', st.emergencyFreeze);
        return sendJson(res, 200, { emergencyFreeze: st.emergencyFreeze });
      }

      // Cyber-Physical & EAP Incident Studio
      if (method === 'GET' && pathname === '/api/incidents') {
        return sendJson(res, 200, { incidents: store.getState().incidents });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const body = await readJsonBody(req);
        const st = store.getState();
        const dam = st.dams.find((d) => d.id === body.damId);
        if (!dam) return sendJson(res, 404, { error: 'Dam not found' });
        const computed = computeIncidentClocksAndExposure(dam, body);
        const incident = {
          id: generateId('inc'),
          damId: dam.id,
          summary: String(body.summary || 'Hydro OT cyber-physical security incident'),
          status: 'OPEN',
          reportedBy: actorFrom(req),
          ...computed,
        };
        const cert = signCertificate(
          'HYIN1',
          {
            incidentId: incident.id,
            damId: dam.id,
            category: incident.category,
            eapCondition: incident.eapCondition,
            fercAndEisac1HourDeadline: incident.clocks.fercAndEisac1HourDeadline,
            totalExposureUsdCents: incident.financialExposure.totalExposureUsdCents,
          },
          store.getActiveSigningKey(),
        );
        incident.certificate = cert.token;
        st.incidents.push(incident);
        store.recordCertificate(cert);
        store.appendAudit('INCIDENT_DECLARED', actorFrom(req), incident.id, {
          damId: dam.id,
          category: incident.category,
          eapCondition: incident.eapCondition,
        });
        store.persist();
        await notifyEvent('incident.declared', {
          incidentId: incident.id,
          damId: dam.id,
          category: incident.category,
          eapCondition: incident.eapCondition,
        });
        return sendJson(res, 201, { incident, certificate: cert });
      }

      // 15-Year AES-256-GCM Live-Metadata AAD Evidence Vault
      if (method === 'GET' && pathname === '/api/vault/evidence') {
        const st = store.getState();
        const damId = urlObj.searchParams.get('damId');
        const list = st.evidenceVault
          .filter((e) => (!damId ? true : e.damId === damId))
          .map(sanitizeEvidenceMetadata);
        return sendJson(res, 200, { evidence: list, activeKekId: store.getActiveKek().kekId });
      }

      if (method === 'POST' && pathname === '/api/vault/evidence') {
        const body = await readJsonBody(req);
        const st = store.getState();
        const dam = st.dams.find((d) => d.id === body.damId);
        if (!dam) return sendJson(res, 404, { error: 'Dam not found' });
        try {
          const rec = sealEvidence({
            damId: dam.id,
            title: body.title,
            category: body.category || 'FERC_PART_12D_DOSSIER',
            content: body.content ?? '',
            retentionDays: body.retentionDays,
            legalHold: Boolean(body.legalHold),
            uploadedBy: actorFrom(req),
            activeKek: store.getActiveKek(),
            allowShortRetentionForTest: Boolean(body.allowShortRetentionForTest),
          });
          const cert = signCertificate(
            'HYVN1',
            {
              evidenceId: rec.id,
              damId: rec.damId,
              contentSha256: rec.contentSha256,
              retentionUntil: rec.retentionUntil,
              legalHold: rec.legalHold,
            },
            store.getActiveSigningKey(),
          );
          rec.certificate = cert.token;
          st.evidenceVault.push(rec);
          store.recordCertificate(cert);
          store.appendAudit('EVIDENCE_SEALED', actorFrom(req), rec.id, {
            damId: rec.damId,
            category: rec.category,
            retentionDays: rec.retentionDays,
          });
          store.persist();
          return sendJson(res, 201, { evidence: sanitizeEvidenceMetadata(rec), certificate: cert });
        } catch (err) {
          return sendJson(res, 400, { error: err.message });
        }
      }

      const unsealMatch = pathname.match(/^\/api\/vault\/evidence\/([^/]+)\/unseal$/);
      if (method === 'POST' && unsealMatch) {
        const evdId = decodeURIComponent(unsealMatch[1]);
        const st = store.getState();
        const rec = st.evidenceVault.find((e) => e.id === evdId);
        if (!rec) return sendJson(res, 404, { error: 'Evidence not found' });
        try {
          const unsealed = unsealEvidence(rec, st.vaultKeks);
          store.appendAudit('EVIDENCE_UNSEALED', actorFrom(req), rec.id, { aadVerified: unsealed.aadVerified });
          store.persist();
          return sendJson(res, 200, { evidenceId: rec.id, ...unsealed });
        } catch (err) {
          return sendJson(res, 422, { error: `AAD/Decryption integrity failure: ${err.message}` });
        }
      }

      const legalHoldMatch = pathname.match(/^\/api\/vault\/evidence\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && legalHoldMatch) {
        const evdId = decodeURIComponent(legalHoldMatch[1]);
        const st = store.getState();
        const rec = st.evidenceVault.find((e) => e.id === evdId);
        if (!rec) return sendJson(res, 404, { error: 'Evidence not found' });
        const body = await readJsonBody(req);
        try {
          updateEvidenceLegalHold(rec, Boolean(body.legalHold), body.reason, st.vaultKeks);
          store.appendAudit('EVIDENCE_LEGAL_HOLD_UPDATED', actorFrom(req), rec.id, {
            legalHold: rec.legalHold,
            reason: rec.legalHoldReason,
          });
          store.persist();
          return sendJson(res, 200, { evidence: sanitizeEvidenceMetadata(rec) });
        } catch (err) {
          return sendJson(res, 409, { error: err.message });
        }
      }

      const shredMatch = pathname.match(/^\/api\/vault\/evidence\/([^/]+)\/shred$/);
      if (method === 'POST' && shredMatch) {
        const evdId = decodeURIComponent(shredMatch[1]);
        const st = store.getState();
        const rec = st.evidenceVault.find((e) => e.id === evdId);
        if (!rec) return sendJson(res, 404, { error: 'Evidence not found' });
        const body = await readJsonBody(req);
        if (!verifyTotp(body.totpCode, st.totpSecret)) {
          return sendJson(res, 401, { error: 'Valid 2FA TOTP code is required to shred vaulted evidence.' });
        }
        const resShred = shredEvidence(rec, { reason: body.reason || 'Retention expired' });
        if (!resShred.ok) {
          return sendJson(res, resShred.httpStatus, { error: resShred.error });
        }
        store.appendAudit('EVIDENCE_SHREDDED', actorFrom(req), rec.id, { reason: rec.shredReason });
        store.persist();
        return sendJson(res, 200, { evidence: sanitizeEvidenceMetadata(rec) });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const st = store.getState();
        const info = rotateVaultKek(st);
        store.appendAudit('VAULT_KEK_ROTATED', actorFrom(req), info.newKekId, info);
        store.persist();
        return sendJson(res, 200, info);
      }

      // Ed25519 Key Rotation
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const fresh = store.rotateSigningKey(actorFrom(req));
        return sendJson(res, 200, {
          activeKid: fresh.kid,
          jwks: store.getJwks(),
        });
      }

      // Portal Session Admin Management
      if (method === 'POST' && pathname === '/api/portal/sessions') {
        const body = await readJsonBody(req);
        const st = store.getState();
        const dam = st.dams.find((d) => d.id === body.damId);
        if (!dam) return sendJson(res, 404, { error: 'Dam not found' });
        const pin = String(body.pin || '').trim();
        if (pin.length < 6) return sendJson(res, 400, { error: 'Portal PIN must be at least 6 characters' });
        const ttlHours = Math.min(168, Math.max(1, Number(body.ttlHours || 24)));
        const session = {
          id: generateId('pts'),
          damId: dam.id,
          regulatorName: String(body.regulatorName || 'FERC Independent Consultant'),
          role: String(body.role || 'REGULATOR_INSPECTOR'),
          pinHash: hashPin(pin),
          expiresAt: new Date(Date.now() + ttlHours * 3600000).toISOString(),
          revoked: false,
          lastIssuedJti: null,
          createdAt: new Date().toISOString(),
        };
        st.portalSessions.push(session);
        store.appendAudit('PORTAL_SESSION_CREATED', actorFrom(req), session.id, {
          damId: dam.id,
          regulatorName: session.regulatorName,
        });
        store.persist();
        return sendJson(res, 201, {
          session: {
            id: session.id,
            damId: session.damId,
            regulatorName: session.regulatorName,
            role: session.role,
            expiresAt: session.expiresAt,
          },
        });
      }

      const revokeMatch = pathname.match(/^\/api\/portal\/sessions\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokeMatch) {
        const jti = decodeURIComponent(revokeMatch[1]);
        const st = store.getState();
        if (!st.revokedJtis.includes(jti)) st.revokedJtis.push(jti);
        for (const s of st.portalSessions) {
          if (s.lastIssuedJti === jti || s.id === jti) s.revoked = true;
        }
        store.appendAudit('PORTAL_TOKEN_REVOKED', actorFrom(req), jti, {});
        store.persist();
        return sendJson(res, 200, { revoked: true, jti });
      }

      // SSRF-Hardened Dual-Secret Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        const st = store.getState();
        return sendJson(res, 200, {
          webhooks: st.webhooks.map(redactWebhook),
          deliveries: st.webhookDeliveries.slice(-50),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const body = await readJsonBody(req);
        const st = store.getState();
        const created = registerWebhook(st, {
          url: body.url,
          events: body.events,
          label: body.label,
          allowLoopbackForTest: allowLoopbackWebhooksForTest,
        });
        if (!created.ok) return sendJson(res, 400, { error: created.error });
        store.appendAudit('WEBHOOK_REGISTERED', actorFrom(req), created.webhook.id, { url: created.webhook.url });
        store.persist();
        return sendJson(res, 201, created);
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        const id = decodeURIComponent(whRotateMatch[1]);
        const st = store.getState();
        const rotated = rotateWebhookSecret(st, id);
        if (!rotated.ok) return sendJson(res, 404, { error: rotated.error });
        store.appendAudit('WEBHOOK_SECRET_ROTATED', actorFrom(req), id, {});
        store.persist();
        return sendJson(res, 200, rotated);
      }

      // Tamper-Evident Audit Ledger Verify & Catalog
      if (method === 'GET' && pathname === '/api/audit/verify') {
        const st = store.getState();
        const verification = verifyAuditChain(st.auditLedger);
        return sendJson(res, verification.valid ? 200 : 409, {
          ...verification,
          recentEntries: st.auditLedger.slice(-20),
        });
      }

      if (method === 'GET' && pathname === '/api/controls/catalog') {
        return sendJson(res, 200, { controls: HYDRO_CONTROL_CATALOG, count: HYDRO_CONTROL_CATALOG.length });
      }

      // OWASP Formula-Neutralized UTF-8 BOM CSV Exporters
      if (method === 'GET' && pathname === '/api/exports/dams.csv') {
        const csv = exportDamsCsv(store.getState().dams);
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'content-disposition': 'attachment; filename="hydrosecforge-dams.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
        const csv = exportIncidentsCsv(store.getState().incidents);
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'content-disposition': 'attachment; filename="hydrosecforge-incidents.csv"',
        });
      }
      const ctrlCsvMatch = pathname.match(/^\/api\/exports\/controls\/([^/]+)\.csv$/);
      if (method === 'GET' && ctrlCsvMatch) {
        const damId = decodeURIComponent(ctrlCsvMatch[1]);
        const st = store.getState();
        const dam = st.dams.find((d) => d.id === damId);
        if (!dam) return sendJson(res, 404, { error: 'Dam not found' });
        const posture = evaluateCompliancePosture(dam.id, st.controlAssessments, st.waivers);
        const csv = exportControlsCsv(posture);
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'content-disposition': `attachment; filename="hydrosecforge-controls-${dam.id}.csv"`,
        });
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      if (err.message === 'INVALID_JSON') return sendJson(res, 400, { error: 'Malformed JSON body' });
      if (err.message === 'PAYLOAD_TOO_LARGE') return sendJson(res, 413, { error: 'Request payload exceeds 1 MB limit' });
      return sendJson(res, 500, { error: 'Internal server error', detail: err.message });
    }
  });

  function close() {
    sseHub.closeAll();
    return new Promise((resolve) => server.close(() => resolve()));
  }

  return { server, store, sseHub, close, apiKey };
}

// Start standalone if invoked directly
const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);
if (isDirectRun) {
  const port = Number(process.env.PORT || 4135);
  const host = process.env.HOST || '127.0.0.1';
  const dataFile = process.env.HYDROSECFORGE_DATA_FILE || path.resolve(__dirname, '..', 'data', 'hydrosecforge-state.json');
  const { server } = createHydroSecServer({ dataFile });
  server.listen(port, host, () => {
    console.log(`HydroSecForge v1.0.0 listening on http://${host}:${port}`);
  });
}
