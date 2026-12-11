import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  generateId,
  timingSafeEqualStr,
  signCertificate,
  verifyCertificate,
  verifyTotp,
  verifyAuditChain,
  hashPin,
  verifyPin,
} from './security.js';
import { createStore } from './store.js';
import { seedInitialState } from './seed.js';
import {
  validateApiWellNumber,
  validateEpaGhgrpId,
  validateEpaClassViPermit,
  validateEuEtsInstallationId,
  validateCcusAssetId,
  validateIdentifiersBatch,
  classifyCcusScope,
  evaluateSafetyPlcGate,
  evaluateFirmwareOtaGate,
  evaluateMrvTelemetryBatch,
  evaluateIncidentClocksAndExposure,
} from './ccus-engine.js';
import {
  CONTROL_CATALOG,
  initializeDefaultControlAssessments,
  computeReadinessPosture,
  createWaiverRecord,
  getControlById,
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
  exportFacilitiesCsv,
  exportMrvLedgerCsv,
  exportIncidentsCsv,
  exportAuditCsv,
  renderPrintableDossierHtml,
} from './exporters.js';
import { buildOpenApiSpec } from './openapi.js';
import { createSseHub } from './sse-hub.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

const STRICT_UI_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'";

function setCommonSecurityHeaders(res, csp = STRICT_UI_CSP) {
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('x-frame-options', 'DENY');
  res.setHeader('referrer-policy', 'no-referrer');
  res.setHeader('permissions-policy', 'geolocation=(), microphone=(), camera=()');
  res.setHeader('content-security-policy', csp);
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  setCommonSecurityHeaders(res);
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function readJsonBody(req, maxBytes = 1048576) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(Object.assign(new Error('Payload too large'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!chunks.length) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(Object.assign(new Error('Invalid JSON payload'), { statusCode: 400 }));
      }
    });
    req.on('error', reject);
  });
}

export function createApp(options = {}) {
  const apiKey = options.apiKey || process.env.CCUSSECFORGE_API_KEY || 'ccus-dev-admin-key-2026';
  const allowLoopbackWebhooksForTest = Boolean(options.allowLoopbackWebhooksForTest);
  const allowShortRetentionForTest = Boolean(options.allowShortRetentionForTest);

  const store = createStore({
    dataFile: options.dataFile,
    seedFn: options.seed === false ? null : seedInitialState,
  });
  const sseHub = createSseHub();

  function isAuthenticated(req) {
    const headerKey = req.headers['x-api-key'];
    if (typeof headerKey === 'string' && timingSafeEqualStr(headerKey.trim(), apiKey)) return true;
    const auth = req.headers.authorization;
    if (typeof auth === 'string' && auth.startsWith('Bearer ')) {
      const token = auth.slice(7).trim();
      if (timingSafeEqualStr(token, apiKey)) return true;
    }
    return false;
  }

  function extractBearerToken(req) {
    const auth = req.headers.authorization;
    if (typeof auth === 'string' && auth.startsWith('Bearer ')) return auth.slice(7).trim();
    return null;
  }

  function requireAdmin(req, res) {
    if (!isAuthenticated(req)) {
      sendJson(res, 401, { error: 'Unauthorized: valid x-api-key or Bearer token required' });
      return false;
    }
    return true;
  }

  function checkTotp(req, body) {
    const code = body?.totpCode || req.headers['x-totp-code'];
    const state = store.getState();
    return verifyTotp(code, state.totpSecret);
  }

  function serveStaticFile(res, relFile) {
    const safePath = path.normalize(relFile).replace(/^(\.\.[/\\])+/, '');
    const fullPath = path.join(PUBLIC_DIR, safePath);
    if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
      sendJson(res, 404, { error: 'Not found' });
      return;
    }
    const ext = path.extname(fullPath);
    const mime = MIME_TYPES[ext] || 'application/octet-stream';
    const isWidget = path.basename(fullPath) === 'widget.js';
    setCommonSecurityHeaders(
      res,
      isWidget ? "default-src 'self'; script-src 'self'; style-src 'unsafe-inline'" : STRICT_UI_CSP,
    );
    res.writeHead(200, { 'content-type': mime, 'cache-control': 'no-cache' });
    fs.createReadStream(fullPath).pipe(res);
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || '/', 'http://localhost');
      const pathname = url.pathname;
      const method = (req.method || 'GET').toUpperCase();
      const state = store.getState();

      // --- PUBLIC ENDPOINTS ---
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          product: 'CCUSSecForge',
          version: '1.0.0',
          emergencyFreezeActive: Boolean(state.emergencyFreeze?.active),
          facilitiesCount: state.facilities.length,
          auditChainLength: state.auditLedger.length,
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, store.getJwks());
      }

      if (method === 'GET' && pathname === '/openapi.json') {
        return sendJson(res, 200, buildOpenApiSpec(req.headers.host));
      }

      // Public static UI, Regulator Portal & Trust Badge Widget
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, 'index.html');
      }
      if (method === 'GET' && pathname === '/portal') {
        return serveStaticFile(res, 'portal.html');
      }
      if (
        method === 'GET' &&
        ['/app.js', '/styles.css', '/portal.html', '/portal.js', '/widget.js'].includes(pathname)
      ) {
        return serveStaticFile(res, pathname.slice(1));
      }

      // Public Trust Badge summary (zero-leakage summary for embeddable Shadow-DOM widget)
      if (method === 'GET' && pathname.startsWith('/api/v1/public/badge/')) {
        const facId = decodeURIComponent(pathname.slice('/api/v1/public/badge/'.length));
        const fac = state.facilities.find((f) => f.id === facId);
        if (!fac) return sendJson(res, 404, { error: 'Facility not found' });
        const posture = computeReadinessPosture(state, fac.id);
        return sendJson(res, 200, {
          product: 'CCUSSecForge',
          facilityId: fac.id,
          facilityName: fac.name,
          hazardTier: fac.scope?.hazardTier,
          postureGrade: posture.postureGrade,
          scorePct: posture.scorePct,
          emergencyFreezeActive: Boolean(state.emergencyFreeze?.active),
          verifiedAt: new Date().toISOString(),
        });
      }

      // Public Regulator Portal Auth (PIN -> CCPT1 short-lived Ed25519 token)
      if (method === 'POST' && pathname === '/api/v1/portal/auth') {
        const body = await readJsonBody(req);
        const session = state.portalSessions.find((s) => s.id === body.sessionId);
        if (!session || session.revoked) {
          return sendJson(res, 401, { error: 'Invalid or revoked portal session' });
        }
        if (new Date(session.expiresAt).getTime() < Date.now()) {
          return sendJson(res, 401, { error: 'Portal session expired' });
        }
        if (!verifyPin(body.pin || '', session.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid regulator PIN' });
        }
        const cert = signCertificate(
          'CCPT1',
          {
            sessionId: session.id,
            facilityId: session.facilityId,
            regulatorName: session.regulatorName,
            role: 'REGULATOR_READ_ONLY',
            expiresAt: session.expiresAt,
          },
          store.getActiveSigningKey(),
        );
        session.activeJtis = session.activeJtis || [];
        session.activeJtis.push(cert.jti);
        store.appendAudit('PORTAL_REGULATOR_AUTHENTICATED', session.regulatorName, session.id, {
          facilityId: session.facilityId,
          jti: cert.jti,
        });
        store.persist();
        return sendJson(res, 200, {
          token: cert.token,
          jti: cert.jti,
          expiresAt: session.expiresAt,
          facilityId: session.facilityId,
        });
      }

      // Public Regulator Portal Zero-Leakage View (Bearer CCPT1 token ONLY — never leaks internal secrets/Keks/webhooks)
      if (method === 'GET' && pathname === '/api/v1/portal/view') {
        const token = extractBearerToken(req);
        if (!token) return sendJson(res, 401, { error: 'Bearer CCPT1 regulator token required' });
        const verification = verifyCertificate(token, state.signingKeys, {
          expectedPrefix: 'CCPT1',
          revokedJtis: store.getRevokedJtiSet(),
        });
        if (!verification.valid) {
          return sendJson(res, 401, { error: verification.error, revoked: Boolean(verification.revoked) });
        }
        const facId = verification.payload.facilityId;
        const fac = state.facilities.find((f) => f.id === facId);
        if (!fac) return sendJson(res, 404, { error: 'Scoped facility not found' });
        const posture = computeReadinessPosture(state, facId);
        return sendJson(res, 200, {
          regulatorName: verification.payload.regulatorName,
          zeroLeakageScope: 'REGULATOR_READ_ONLY',
          facility: {
            id: fac.id,
            name: fac.name,
            operator: fac.operator,
            country: fac.country,
            storageFormation: fac.storageFormation,
            apiWellNumber: fac.apiWellNumber,
            epaClassViPermit: fac.epaClassViPermit,
            epaGhgrpId: fac.epaGhgrpId,
            euEtsInstallationId: fac.euEtsInstallationId,
            ccusAssetId: fac.ccusAssetId,
            scope: fac.scope,
          },
          posture: {
            scorePct: posture.scorePct,
            postureGrade: posture.postureGrade,
            passedCount: posture.passedCount,
            failedNonWaivable: posture.failedNonWaivable,
            totalControls: posture.totalControls,
          },
          mrvSummaries: state.mrvBatches
            .filter((m) => m.facilityId === facId)
            .map((m) => ({
              id: m.id,
              reportingPeriod: m.reportingPeriod,
              netSequesteredTonnes: m.massBalance.netSequesteredTonnes,
              integrityStatus: m.integrityStatus,
              evaluatedAt: m.evaluatedAt,
            })),
          evidenceIndex: state.evidenceVault
            .filter((e) => e.facilityId === facId && e.status === 'SEALED')
            .map((e) => ({
              id: e.id,
              title: e.title,
              category: e.category,
              contentSha256: e.contentSha256,
              retentionUntil: e.retentionUntil,
              legalHold: e.legalHold,
            })),
        });
      }

      // Public offline-style Ed25519 Certificate Verification Endpoint
      if (method === 'POST' && pathname === '/api/v1/certificates/verify') {
        const body = await readJsonBody(req);
        const result = verifyCertificate(body.token, state.signingKeys, {
          expectedPrefix: body.expectedPrefix,
          revokedJtis: store.getRevokedJtiSet(),
        });
        return sendJson(res, 200, result);
      }

      // --- AUTHENTICATED ADMIN / OPERATOR ENDPOINTS ---
      if (!requireAdmin(req, res)) return;

      // SSE Real-Time Event Stream
      if (method === 'GET' && pathname === '/api/v1/events') {
        sseHub.subscribe(req, res);
        return;
      }

      // Dashboard snapshot
      if (method === 'GET' && pathname === '/api/v1/dashboard') {
        const postures = state.facilities.map((f) => computeReadinessPosture(state, f.id));
        const totalNetKg = state.mrvBatches.reduce(
          (acc, m) => acc + BigInt(m.massBalance?.netSequesteredKg || '0'),
          0n,
        );
        const total45qUsdCents = state.mrvBatches.reduce(
          (acc, m) => acc + BigInt(m.valuation?.irs45qCreditUsdCents || '0'),
          0n,
        );
        return sendJson(res, 200, {
          product: 'CCUSSecForge',
          version: '1.0.0',
          emergencyFreeze: state.emergencyFreeze,
          kpis: {
            facilitiesCount: state.facilities.length,
            avgReadinessScorePct: postures.length
              ? Number((postures.reduce((a, p) => a + p.scorePct, 0) / postures.length).toFixed(1))
              : 0,
            safetyEvaluationsCount: state.safetyEvaluations.length,
            blockedSafetyCount: state.safetyEvaluations.filter((s) => !s.passed).length,
            mrvBatchesCount: state.mrvBatches.length,
            totalNetSequesteredTonnes: Number(totalNetKg) / 1000,
            totalIrs45qCreditUsd: (Number(total45qUsdCents) / 100).toFixed(2),
            openIncidentsCount: state.incidents.filter((i) => i.status === 'OPEN').length,
            sealedVaultCount: state.evidenceVault.filter((e) => e.status === 'SEALED').length,
            certificatesCount: state.certificates.length,
            auditChainLength: state.auditLedger.length,
          },
          facilities: state.facilities,
          postures,
          recentSafetyEvaluations: state.safetyEvaluations.slice(-10).reverse(),
          recentMrvBatches: state.mrvBatches.slice(-10).reverse(),
          recentIncidents: state.incidents.slice(-10).reverse(),
        });
      }

      // Domain Identifier Validators
      if (method === 'POST' && pathname === '/api/v1/validators/check') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateIdentifiersBatch(body));
      }

      // Facilities CRUD + Scope Classification + CCSC1 Certificate
      if (method === 'GET' && pathname === '/api/v1/facilities') {
        return sendJson(res, 200, { facilities: state.facilities });
      }

      if (method === 'POST' && pathname === '/api/v1/facilities') {
        const body = await readJsonBody(req);
        if (!body.name) return sendJson(res, 400, { error: 'Facility name is required' });
        if (body.apiWellNumber) {
          const chk = validateApiWellNumber(body.apiWellNumber);
          if (!chk.valid) return sendJson(res, 400, { error: `Invalid apiWellNumber: ${chk.reason}` });
          body.apiWellNumber = chk.normalized;
        }
        if (body.epaGhgrpId) {
          const chk = validateEpaGhgrpId(body.epaGhgrpId);
          if (!chk.valid) return sendJson(res, 400, { error: `Invalid epaGhgrpId: ${chk.reason}` });
          body.epaGhgrpId = chk.normalized;
        }
        if (body.epaClassViPermit) {
          const chk = validateEpaClassViPermit(body.epaClassViPermit);
          if (!chk.valid) return sendJson(res, 400, { error: `Invalid epaClassViPermit: ${chk.reason}` });
          body.epaClassViPermit = chk.normalized;
        }
        if (body.euEtsInstallationId) {
          const chk = validateEuEtsInstallationId(body.euEtsInstallationId);
          if (!chk.valid) return sendJson(res, 400, { error: `Invalid euEtsInstallationId: ${chk.reason}` });
          body.euEtsInstallationId = chk.normalized;
        }
        if (body.ccusAssetId) {
          const chk = validateCcusAssetId(body.ccusAssetId);
          if (!chk.valid) return sendJson(res, 400, { error: `Invalid ccusAssetId: ${chk.reason}` });
          body.ccusAssetId = chk.normalized;
        }

        const fac = {
          id: generateId('fac'),
          name: String(body.name),
          operator: String(body.operator || 'Independent CCUS Operator'),
          jurisdictions: Array.isArray(body.jurisdictions) ? body.jurisdictions : [body.country || 'US'],
          country: String(body.country || 'US').toUpperCase(),
          region: String(body.region || 'Unspecified Basin'),
          storageFormation: String(body.storageFormation || 'SALINE_AQUIFER').toUpperCase(),
          apiWellNumber: body.apiWellNumber || null,
          epaGhgrpId: body.epaGhgrpId || null,
          epaClassViPermit: body.epaClassViPermit || null,
          euEtsInstallationId: body.euEtsInstallationId || null,
          ccusAssetId: body.ccusAssetId || null,
          annualCapacityMt: Number(body.annualCapacityMt ?? 1.0),
          fracturePressureBar: Number(body.fracturePressureBar ?? 220),
          maxInjectionPressureBar: Number(body.maxInjectionPressureBar ?? 180),
          pipelineLengthKm: Number(body.pipelineLengthKm ?? 15),
          nearUsdw: Boolean(body.nearUsdw ?? true),
          creditPathway: String(body.creditPathway || 'POINT_SOURCE_STORAGE').toUpperCase(),
          createdAt: new Date().toISOString(),
        };
        fac.scope = classifyCcusScope(fac);
        state.facilities.push(fac);
        state.controlAssessments[fac.id] = initializeDefaultControlAssessments(fac.id);

        const cert = store.recordCertificate(
          signCertificate(
            'CCSC1',
            {
              facilityId: fac.id,
              facilityName: fac.name,
              hazardTier: fac.scope.hazardTier,
              frameworks: fac.scope.frameworks,
            },
            store.getActiveSigningKey(),
          ),
        );
        store.appendAudit('FACILITY_REGISTERED', body.actor || 'operator', fac.id, {
          name: fac.name,
          hazardTier: fac.scope.hazardTier,
          certJti: cert.jti,
        });
        store.persist();
        sseHub.broadcast('facility.registered', { facilityId: fac.id, name: fac.name });
        return sendJson(res, 201, { facility: fac, certificate: cert });
      }

      // 5-Hard-Block Safety-PLC / Wellhead / CO2 / Microseismic Gate (CCSG1)
      if (method === 'POST' && pathname === '/api/v1/safety-gate/evaluate') {
        const body = await readJsonBody(req);
        const evaluation = evaluateSafetyPlcGate(body);
        state.safetyEvaluations.push(evaluation);
        const cert = store.recordCertificate(
          signCertificate(
            'CCSG1',
            {
              evaluationId: evaluation.id,
              facilityId: evaluation.facilityId,
              verdict: evaluation.verdict,
              hardBlockCodes: evaluation.hardBlocks.map((b) => b.code),
            },
            store.getActiveSigningKey(),
          ),
        );
        store.appendAudit('SAFETY_PLC_GATE_EVALUATED', body.actor || 'operator', evaluation.id, {
          facilityId: evaluation.facilityId,
          verdict: evaluation.verdict,
          hardBlocks: evaluation.hardBlocks.map((b) => b.code),
        });
        store.persist();
        sseHub.broadcast('safety.evaluated', {
          evaluationId: evaluation.id,
          verdict: evaluation.verdict,
          hardBlockCount: evaluation.hardBlocks.length,
        });
        if (!evaluation.passed) {
          await dispatchWebhookEvent(state, 'safety.hard_block', evaluation, { dryRun: true });
        }
        return sendJson(res, evaluation.httpStatus, { evaluation, certificate: cert });
      }

      // Signed Wellhead/SIS Firmware OTA Gate (2FA TOTP + Global Emergency Freeze 451 + CCFW1)
      if (method === 'POST' && pathname === '/api/v1/firmware/evaluate') {
        const body = await readJsonBody(req);
        if (state.emergencyFreeze?.active) {
          const frozen = evaluateFirmwareOtaGate(body, { emergencyFreezeActive: true });
          state.firmwareReleases.push(frozen);
          store.appendAudit('FIRMWARE_OTA_FROZEN_451', body.requester || 'operator', frozen.id, {
            facilityId: body.facilityId,
          });
          store.persist();
          return sendJson(res, 451, { release: frozen });
        }
        if (!checkTotp(req, body)) {
          return sendJson(res, 403, { error: 'Valid RFC 6238 2FA TOTP code required for firmware OTA e-Sig approval' });
        }
        const release = evaluateFirmwareOtaGate(body, { emergencyFreezeActive: false });
        state.firmwareReleases.push(release);
        const cert = store.recordCertificate(
          signCertificate(
            'CCFW1',
            {
              releaseId: release.id,
              facilityId: release.facilityId,
              firmwareVersion: release.firmwareVersion,
              sha256Digest: release.sha256Digest,
              verdict: release.verdict,
            },
            store.getActiveSigningKey(),
          ),
        );
        store.appendAudit('FIRMWARE_OTA_EVALUATED', body.approver || 'operator', release.id, {
          verdict: release.verdict,
          violations: release.violations.map((v) => v.code),
        });
        store.persist();
        sseHub.broadcast('firmware.evaluated', { releaseId: release.id, verdict: release.verdict });
        return sendJson(res, release.httpStatus, { release, certificate: cert });
      }

      // Global Emergency Injection & Firmware Freeze Kill-Switch (2FA protected)
      if (method === 'POST' && pathname === '/api/v1/emergency-freeze') {
        const body = await readJsonBody(req);
        if (!checkTotp(req, body)) {
          return sendJson(res, 403, { error: 'Valid 2FA TOTP code required to toggle Emergency Freeze Kill-Switch' });
        }
        state.emergencyFreeze = {
          active: Boolean(body.active),
          reason: body.active ? String(body.reason || 'Emergency Injection/OTA Freeze Activated') : null,
          activatedBy: body.actor || 'chief-ot-officer',
          activatedAt: new Date().toISOString(),
        };
        store.appendAudit(
          body.active ? 'EMERGENCY_FREEZE_ACTIVATED' : 'EMERGENCY_FREEZE_CLEARED',
          state.emergencyFreeze.activatedBy,
          'global',
          { reason: state.emergencyFreeze.reason },
        );
        store.persist();
        sseHub.broadcast('emergency.freeze', state.emergencyFreeze);
        return sendJson(res, 200, { emergencyFreeze: state.emergencyFreeze });
      }

      // Exact BigInt Carbon Sequestration MRV, Physics & Microseismic Batch (CCMV1)
      if (method === 'POST' && pathname === '/api/v1/mrv/evaluate') {
        const body = await readJsonBody(req);
        const batch = evaluateMrvTelemetryBatch(body);
        state.mrvBatches.push(batch);
        const cert = store.recordCertificate(
          signCertificate(
            'CCMV1',
            {
              batchId: batch.id,
              facilityId: batch.facilityId,
              reportingPeriod: batch.reportingPeriod,
              netSequesteredKg: batch.massBalance.netSequesteredKg,
              irs45qCreditUsdCents: batch.valuation.irs45qCreditUsdCents,
              integrityStatus: batch.integrityStatus,
            },
            store.getActiveSigningKey(),
          ),
        );
        store.appendAudit('MRV_BATCH_EVALUATED', body.actor || 'operator', batch.id, {
          facilityId: batch.facilityId,
          integrityStatus: batch.integrityStatus,
          anomalyCodes: batch.anomalies.map((a) => a.code),
        });
        store.persist();
        sseHub.broadcast('mrv.evaluated', {
          batchId: batch.id,
          integrityStatus: batch.integrityStatus,
          netSequesteredTonnes: batch.massBalance.netSequesteredTonnes,
        });
        return sendJson(res, 200, { batch, certificate: cert });
      }

      // Cyber-Physical, CO2 Release & Induced-Seismicity Incidents (CCIN1)
      if (method === 'GET' && pathname === '/api/v1/incidents') {
        return sendJson(res, 200, { incidents: state.incidents });
      }

      if (method === 'POST' && pathname === '/api/v1/incidents') {
        const body = await readJsonBody(req);
        const incident = evaluateIncidentClocksAndExposure(body);
        state.incidents.push(incident);
        const cert = store.recordCertificate(
          signCertificate(
            'CCIN1',
            {
              incidentId: incident.id,
              facilityId: incident.facilityId,
              severity: incident.severity,
              totalUsdExposureCents: incident.exposure.totalUsdExposureCents,
              euNis2ReserveEurCents: incident.exposure.euNis2ReserveEurCents,
            },
            store.getActiveSigningKey(),
          ),
        );
        store.appendAudit('INCIDENT_LOGGED', body.actor || 'incident-commander', incident.id, {
          facilityId: incident.facilityId,
          severity: incident.severity,
          totalUsdExposure: incident.exposure.totalUsdExposure,
        });
        store.persist();
        sseHub.broadcast('incident.logged', { incidentId: incident.id, severity: incident.severity });
        return sendJson(res, 201, { incident, certificate: cert });
      }

      // 18-Control Regulatory Catalog & Readiness Posture
      if (method === 'GET' && pathname === '/api/v1/controls/catalog') {
        return sendJson(res, 200, { controls: CONTROL_CATALOG });
      }

      const postureMatch = pathname.match(/^\/api\/v1\/controls\/([^/]+)$/);
      if (method === 'GET' && postureMatch) {
        const facId = decodeURIComponent(postureMatch[1]);
        return sendJson(res, 200, computeReadinessPosture(state, facId));
      }

      const ctrlUpdateMatch = pathname.match(/^\/api\/v1\/controls\/([^/]+)\/([^/]+)$/);
      if (method === 'PUT' && ctrlUpdateMatch) {
        const facId = decodeURIComponent(ctrlUpdateMatch[1]);
        const ctrlId = decodeURIComponent(ctrlUpdateMatch[2]).toUpperCase();
        if (!getControlById(ctrlId)) return sendJson(res, 404, { error: `Unknown control ${ctrlId}` });
        const body = await readJsonBody(req);
        if (!state.controlAssessments[facId]) {
          state.controlAssessments[facId] = initializeDefaultControlAssessments(facId);
        }
        state.controlAssessments[facId][ctrlId] = {
          controlId: ctrlId,
          facilityId: facId,
          status: String(body.status || 'PASS').toUpperCase(),
          evidenceRef: body.evidenceRef || null,
          notes: body.notes || null,
          updatedBy: body.actor || 'compliance-officer',
          updatedAt: new Date().toISOString(),
        };
        store.appendAudit('CONTROL_UPDATED', body.actor || 'compliance-officer', `${facId}:${ctrlId}`, {
          status: state.controlAssessments[facId][ctrlId].status,
        });
        store.persist();
        const posture = computeReadinessPosture(state, facId);
        return sendJson(res, 200, { assessment: state.controlAssessments[facId][ctrlId], posture });
      }

      // 2FA Waivers (Non-Waivable CC-01..CC-04 -> HTTP 403, Waivable -> CCWV1)
      if (method === 'POST' && pathname === '/api/v1/waivers') {
        const body = await readJsonBody(req);
        if (!checkTotp(req, body)) {
          return sendJson(res, 403, { error: 'Valid 2FA TOTP code required for compliance waiver issuance' });
        }
        const resObj = createWaiverRecord(body);
        if (!resObj.ok) {
          return sendJson(res, resObj.httpStatus, { error: resObj.error });
        }
        state.waivers.push(resObj.waiver);
        const cert = store.recordCertificate(
          signCertificate(
            'CCWV1',
            {
              waiverId: resObj.waiver.id,
              facilityId: resObj.waiver.facilityId,
              controlId: resObj.waiver.controlId,
              expiresAt: resObj.waiver.expiresAt,
            },
            store.getActiveSigningKey(),
          ),
        );
        store.appendAudit('WAIVER_ISSUED', resObj.waiver.approver, resObj.waiver.id, {
          facilityId: resObj.waiver.facilityId,
          controlId: resObj.waiver.controlId,
        });
        store.persist();
        return sendJson(res, 201, { waiver: resObj.waiver, certificate: cert });
      }

      // Signed Compliance Posture Attestation (CCPA1 — blocked on Audit Regression Gate)
      const attestMatch = pathname.match(/^\/api\/v1\/attestations\/([^/]+)$/);
      if (method === 'POST' && attestMatch) {
        const facId = decodeURIComponent(attestMatch[1]);
        const posture = computeReadinessPosture(state, facId);
        if (posture.auditRegressionBlocked) {
          return sendJson(res, 423, {
            error: 'Audit Regression Gate BLOCKED attestation issuance due to failed safety invariant, expired waiver, or score < 80%',
            posture,
          });
        }
        const cert = store.recordCertificate(
          signCertificate(
            'CCPA1',
            {
              facilityId: facId,
              scorePct: posture.scorePct,
              postureGrade: posture.postureGrade,
              passedCount: posture.passedCount,
              totalControls: posture.totalControls,
            },
            store.getActiveSigningKey(),
          ),
        );
        store.appendAudit('POSTURE_ATTESTATION_ISSUED', 'compliance-officer', facId, {
          scorePct: posture.scorePct,
          jti: cert.jti,
        });
        store.persist();
        return sendJson(res, 201, { posture, certificate: cert });
      }

      // 20-Year AES-256-GCM Live-Metadata AAD Evidence Vault (CCVN1)
      if (method === 'GET' && pathname === '/api/v1/vault') {
        return sendJson(res, 200, {
          activeKekId: store.getActiveKek().kekId,
          records: state.evidenceVault.map(sanitizeEvidenceMetadata),
        });
      }

      if (method === 'POST' && pathname === '/api/v1/vault') {
        const body = await readJsonBody(req);
        try {
          const rec = sealEvidence({
            facilityId: body.facilityId,
            title: body.title,
            category: body.category,
            content: body.content,
            retentionDays: body.retentionDays,
            legalHold: body.legalHold,
            uploadedBy: body.uploadedBy || 'operator',
            activeKek: store.getActiveKek(),
            allowShortRetentionForTest: allowShortRetentionForTest && Boolean(body.allowShortRetentionForTest),
          });
          state.evidenceVault.push(rec);
          const cert = store.recordCertificate(
            signCertificate(
              'CCVN1',
              {
                evidenceId: rec.id,
                facilityId: rec.facilityId,
                contentSha256: rec.contentSha256,
                retentionUntil: rec.retentionUntil,
                legalHold: rec.legalHold,
              },
              store.getActiveSigningKey(),
            ),
          );
          store.appendAudit('VAULT_EVIDENCE_SEALED', rec.uploadedBy, rec.id, {
            facilityId: rec.facilityId,
            contentSha256: rec.contentSha256,
            retentionDays: rec.retentionDays,
          });
          store.persist();
          return sendJson(res, 201, { record: sanitizeEvidenceMetadata(rec), certificate: cert });
        } catch (err) {
          return sendJson(res, 400, { error: err.message });
        }
      }

      if (method === 'POST' && pathname === '/api/v1/vault/rotate-kek') {
        const result = rotateVaultKek(state);
        store.appendAudit('VAULT_KEK_ROTATED', 'security-admin', result.newKekId, result);
        store.persist();
        return sendJson(res, 200, result);
      }

      const vaultActionMatch = pathname.match(/^\/api\/v1\/vault\/([^/]+)\/(unseal|legal-hold|shred)$/);
      if (method === 'POST' && vaultActionMatch) {
        const evdId = decodeURIComponent(vaultActionMatch[1]);
        const action = vaultActionMatch[2];
        const rec = state.evidenceVault.find((e) => e.id === evdId);
        if (!rec) return sendJson(res, 404, { error: 'Evidence record not found' });

        if (action === 'unseal') {
          try {
            const unsealed = unsealEvidence(rec, state.vaultKeks);
            return sendJson(res, 200, { id: rec.id, ...unsealed });
          } catch (err) {
            return sendJson(res, 409, { error: `Vault AAD/integrity failure: ${err.message}` });
          }
        }

        const body = await readJsonBody(req);
        if (action === 'legal-hold') {
          try {
            const updated = updateEvidenceLegalHold(rec, body.legalHold, body.reason, state.vaultKeks);
            store.appendAudit('VAULT_LEGAL_HOLD_UPDATED', body.actor || 'legal-counsel', rec.id, {
              legalHold: updated.legalHold,
              reason: updated.legalHoldReason,
            });
            store.persist();
            return sendJson(res, 200, { record: sanitizeEvidenceMetadata(updated) });
          } catch (err) {
            return sendJson(res, 409, { error: err.message });
          }
        }

        if (action === 'shred') {
          if (!checkTotp(req, body)) {
            return sendJson(res, 403, { error: 'Valid 2FA TOTP code required to cryptographically shred vault evidence' });
          }
          const resObj = shredEvidence(rec, {
            nowMs: body.simulatedNowMs ? Number(body.simulatedNowMs) : Date.now(),
            reason: body.reason || 'Retention expired',
          });
          if (!resObj.ok) {
            return sendJson(res, resObj.httpStatus, { error: resObj.error });
          }
          store.appendAudit('VAULT_EVIDENCE_SHREDDED', body.actor || 'records-officer', rec.id, {
            reason: rec.shredReason,
          });
          store.persist();
          return sendJson(res, 200, { record: sanitizeEvidenceMetadata(rec) });
        }
      }

      // Ed25519 JWKS Key Rotation
      if (method === 'POST' && pathname === '/api/v1/keys/rotate') {
        const fresh = store.rotateSigningKey('security-admin');
        return sendJson(res, 200, {
          newKid: fresh.kid,
          totalKeys: state.signingKeys.length,
          jwks: store.getJwks(),
        });
      }

      // Regulator Portal Session Management
      if (method === 'POST' && pathname === '/api/v1/portal/sessions') {
        const body = await readJsonBody(req);
        const pin = String(body.pin || '').trim();
        if (pin.length < 6) return sendJson(res, 400, { error: 'Regulator portal PIN must be at least 6 characters' });
        const ttlHours = Math.min(168, Math.max(1, Number(body.ttlHours) || 24));
        const session = {
          id: generateId('prt'),
          facilityId: body.facilityId || state.facilities[0]?.id,
          regulatorName: String(body.regulatorName || 'EPA Region 6 UIC Inspector'),
          pinHash: hashPin(pin),
          revoked: false,
          activeJtis: [],
          createdAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + ttlHours * 3600000).toISOString(),
        };
        state.portalSessions.push(session);
        store.appendAudit('PORTAL_SESSION_CREATED', 'compliance-officer', session.id, {
          facilityId: session.facilityId,
          regulatorName: session.regulatorName,
        });
        store.persist();
        return sendJson(res, 201, {
          sessionId: session.id,
          facilityId: session.facilityId,
          regulatorName: session.regulatorName,
          expiresAt: session.expiresAt,
        });
      }

      const revokePortalMatch = pathname.match(/^\/api\/v1\/portal\/sessions\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokePortalMatch) {
        const sid = decodeURIComponent(revokePortalMatch[1]);
        const session = state.portalSessions.find((s) => s.id === sid);
        if (!session) return sendJson(res, 404, { error: 'Portal session not found' });
        session.revoked = true;
        for (const jti of session.activeJtis || []) {
          if (!state.revokedJtis.includes(jti)) state.revokedJtis.push(jti);
        }
        store.appendAudit('PORTAL_SESSION_REVOKED', 'security-admin', sid, {
          revokedJtisCount: (session.activeJtis || []).length,
        });
        store.persist();
        return sendJson(res, 200, { revoked: true, sessionId: sid, revokedJtis: session.activeJtis || [] });
      }

      // SSRF-Hardened Dual-Secret HMAC-SHA256 Webhooks
      if (method === 'GET' && pathname === '/api/v1/webhooks') {
        return sendJson(res, 200, {
          webhooks: state.webhooks.map(redactWebhook),
          recentDeliveries: state.webhookDeliveries.slice(-20).reverse(),
        });
      }

      if (method === 'POST' && pathname === '/api/v1/webhooks') {
        const body = await readJsonBody(req);
        const result = registerWebhook(state, {
          url: body.url,
          events: body.events,
          label: body.label,
          allowLoopbackForTest: allowLoopbackWebhooksForTest && Boolean(body.allowLoopbackForTest),
        });
        if (!result.ok) return sendJson(res, 400, { error: result.error });
        store.appendAudit('WEBHOOK_REGISTERED', 'admin', result.webhook.id, { url: result.webhook.url });
        store.persist();
        return sendJson(res, 201, result);
      }

      const rotateHookMatch = pathname.match(/^\/api\/v1\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && rotateHookMatch) {
        const wid = decodeURIComponent(rotateHookMatch[1]);
        const result = rotateWebhookSecret(state, wid);
        if (!result.ok) return sendJson(res, 404, { error: result.error });
        store.appendAudit('WEBHOOK_SECRET_ROTATED', 'admin', wid, {});
        store.persist();
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/v1/webhooks/dispatch-test') {
        const body = await readJsonBody(req);
        const deliveries = await dispatchWebhookEvent(
          state,
          body.eventType || 'ccus.test',
          body.payload || { ok: true },
          { dryRun: Boolean(body.dryRun) },
        );
        store.persist();
        return sendJson(res, 200, { deliveries });
      }

      // OWASP Formula-Neutralized Raw UTF-8 BOM CSV Exports
      const csvMatch = pathname.match(/^\/api\/v1\/exports\/(facilities|mrv|incidents|audit)\.csv$/);
      if (method === 'GET' && csvMatch) {
        const kind = csvMatch[1];
        const csv =
          kind === 'facilities'
            ? exportFacilitiesCsv(state)
            : kind === 'mrv'
              ? exportMrvLedgerCsv(state)
              : kind === 'incidents'
                ? exportIncidentsCsv(state)
                : exportAuditCsv(state);
        setCommonSecurityHeaders(res);
        res.writeHead(200, {
          'content-type': 'text/csv; charset=utf-8',
          'content-disposition': `attachment; filename="ccussecforge-${kind}.csv"`,
          'cache-control': 'no-store',
        });
        res.end(csv);
        return;
      }

      // Printable A4 HTML Regulatory Dossier (SHA-256 CSP style hash, zero unsafe-inline)
      const dossierMatch = pathname.match(/^\/api\/v1\/dossier\/([^/]+)$/);
      if (method === 'GET' && dossierMatch) {
        const facId = decodeURIComponent(dossierMatch[1]);
        const { html, styleHash } = renderPrintableDossierHtml(state, facId);
        const dossierCsp = `default-src 'none'; style-src '${styleHash}'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'`;
        setCommonSecurityHeaders(res, dossierCsp);
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
        res.end(html);
        return;
      }

      // Tamper-Evident Audit Ledger Verification
      if (method === 'GET' && pathname === '/api/v1/audit/verify') {
        return sendJson(res, 200, {
          verification: verifyAuditChain(state.auditLedger),
          recentEntries: state.auditLedger.slice(-25).reverse(),
        });
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      const code = err.statusCode || 500;
      sendJson(res, code, { error: err.message || 'Internal Server Error' });
    }
  });

  return {
    server,
    store,
    sseHub,
    apiKey,
    close: () =>
      new Promise((resolve) => {
        sseHub.closeAll();
        server.close(() => resolve());
      }),
  };
}

export function startServer(options = {}) {
  const port = Number(options.port ?? process.env.PORT ?? 4136);
  const host = options.host || process.env.HOST || '127.0.0.1';
  const app = createApp(options);
  return new Promise((resolve) => {
    app.server.listen(port, host, () => {
      const addr = app.server.address();
      resolve({
        ...app,
        port: addr.port,
        host,
        baseUrl: `http://${host}:${addr.port}`,
      });
    });
  });
}

// Run directly when executed via `node src/server.js`
if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const dataFile = process.env.CCUSSECFORGE_DATA_FILE || path.resolve(__dirname, '..', 'data', 'ccussecforge-state.json');
  startServer({ dataFile }).then(({ baseUrl }) => {
    console.log(`CCUSSecForge v1.0.0 listening at ${baseUrl}`);
  });
}
