import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { AtomicStore } from './store.js';
import { SseHub } from './sse-hub.js';
import {
  appendAuditEntry,
  createRateLimiter,
  generateId,
  hashSecret,
  signCertificate,
  verifyAuditChain,
  verifyCertificate,
  verifySecret,
} from './security.js';
import {
  buildIncidentRecord,
  classifyFacilityScope,
  evaluateFirmwareGate,
  evaluateRfnboBatch,
  evaluateSafetyGate,
  validateAtexCertificate,
  validateDoeH2HubOrFrsId,
  validateEicCode,
  validateElectrolyzerAssetId,
  validateHrsStationId,
  validateSaeJ2601Profile,
} from './h2sec-engine.js';
import {
  computeFacilityComplianceSummary,
  createRiskWaiver,
  initializeControlsForFacility,
  updateControlAssessment,
} from './compliance-engine.js';
import {
  retrieveVaultEvidence,
  rotateVaultKek,
  sanitizeVaultItem,
  setVaultLegalHold,
  shredVaultEvidence,
  storeVaultEvidence,
} from './vault-engine.js';
import {
  dispatchWebhookEvent,
  redactWebhook,
  registerWebhook,
  rotateWebhookSecret,
} from './webhook-engine.js';
import {
  exportControlsCsv,
  exportRfnboBatchesCsv,
  renderPrintableDossierHtml,
} from './exporters.js';
import { buildOpenApiSpec } from './openapi.js';
import { seedDemoData } from './seed.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');
const MAX_BODY_BYTES = 1024 * 1024; // 1 MB cap

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        const err = new Error('Payload too large (max 1 MB)');
        err.statusCode = 413;
        reject(err);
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
        const err = new Error('Malformed JSON request body');
        err.statusCode = 400;
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    ...extraHeaders,
  });
  res.end(body);
}

function sendText(res, statusCode, text, contentType, extraHeaders = {}) {
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    ...extraHeaders,
  });
  res.end(text);
}

function authenticate(req, state) {
  const apiKey = req.headers['x-api-key'] || (req.headers.authorization?.startsWith('Bearer ') ? req.headers.authorization.slice(7).trim() : null);
  if (!apiKey) return null;
  for (const rec of state.auth.apiKeys) {
    if (verifySecret(apiKey, rec.keyHash)) {
      return { id: rec.id, role: rec.role, label: rec.label };
    }
  }
  return null;
}

function requireRole(authUser, allowedRoles) {
  if (!authUser) {
    const err = new Error('Missing or invalid API key (provide x-api-key header)');
    err.statusCode = 401;
    throw err;
  }
  if (!allowedRoles.includes(authUser.role)) {
    const err = new Error(`Forbidden: role '${authUser.role}' lacks permission (requires ${allowedRoles.join(' or ')})`);
    err.statusCode = 403;
    throw err;
  }
}

export function createApp(options = {}) {
  const dataFile = options.dataFile === undefined ? path.resolve(__dirname, '..', 'data', 'h2secforge-state.json') : options.dataFile;
  const store = new AtomicStore(dataFile, {
    adminKey: options.adminKey || process.env.H2SF_ADMIN_KEY || 'h2sf_admin_demo_key_2026',
    operatorKey: options.operatorKey || process.env.H2SF_OPERATOR_KEY || 'h2sf_operator_demo_key_2026',
    auditorKey: options.auditorKey || process.env.H2SF_AUDITOR_KEY || 'h2sf_auditor_demo_key_2026',
    totpSecret: options.totpSecret || process.env.H2SF_TOTP_SECRET,
  });

  if (options.seed !== false) {
    seedDemoData(store);
  }

  const sseHub = new SseHub();
  const rateLimiter = createRateLimiter({ maxRequests: options.rateLimitMax || 600, windowMs: 60_000 });
  const webhookOptions = {
    allowLoopback: Boolean(options.allowLoopbackWebhooks),
    dryRun: Boolean(options.dryRunWebhooks),
  };

  function getFacilityOr404(id) {
    const fac = store.getState().facilities.find((f) => f.id === id);
    if (!fac) {
      const err = new Error(`Hydrogen facility '${id}' not found`);
      err.statusCode = 404;
      throw err;
    }
    return fac;
  }

  function serveStatic(reqPath, res) {
    const cleanRel = reqPath === '/' ? 'index.html' : reqPath.replace(/^\/+/, '');
    const resolved = path.resolve(PUBLIC_DIR, cleanRel);
    if (!resolved.startsWith(PUBLIC_DIR) || !fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
      return false;
    }
    const ext = path.extname(resolved).toLowerCase();
    const content = fs.readFileSync(resolved);
    const headers = {
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
    };
    if (cleanRel === 'widget.js') {
      headers['Access-Control-Allow-Origin'] = '*';
      headers['Cross-Origin-Resource-Policy'] = 'cross-origin';
    } else {
      headers['X-Frame-Options'] = 'DENY';
      headers['Content-Security-Policy'] = "default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'";
    }
    res.writeHead(200, headers);
    res.end(content);
    return true;
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = url.pathname;
      const method = req.method.toUpperCase();

      // Rate limit API traffic
      if (pathname.startsWith('/api/')) {
        const ip = req.socket?.remoteAddress || 'local';
        const rl = rateLimiter.check(ip);
        if (!rl.allowed) {
          return sendJson(res, 429, { error: 'Rate limit exceeded', resetAt: new Date(rl.resetAt).toISOString() });
        }
      }

      // CORS preflight for public widget
      if (method === 'OPTIONS' && pathname.startsWith('/api/v1/widget/')) {
        res.writeHead(204, {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type',
        });
        return res.end();
      }

      const state = store.getState();

      // --- PUBLIC ENDPOINTS ---
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          product: 'H2SecForge',
          version: state.meta.version,
          facilities: state.facilities.length,
          emergencyFreeze: state.meta.emergencyFreeze.active,
          sseClients: sseHub.getClientCount(),
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, store.getJwks(), { 'Access-Control-Allow-Origin': '*' });
      }

      if (method === 'GET' && pathname === '/api/v1/openapi.json') {
        return sendJson(res, 200, buildOpenApiSpec(req.headers.host, req.headers['x-forwarded-proto'] || 'http'));
      }

      if (method === 'POST' && pathname === '/api/v1/certificates/verify') {
        const body = await readJsonBody(req);
        const result = verifyCertificate(body.token, state.signingKeys, {
          expectedPrefix: body.expectedPrefix,
          revokedJtis: new Set(state.revokedJtis),
        });
        return sendJson(res, result.valid ? 200 : 400, result);
      }

      // Public Zero-Leakage Widget Badge JSON
      const widgetMatch = /^\/api\/v1\/widget\/([^/]+)$/.exec(pathname);
      if (method === 'GET' && widgetMatch) {
        const fac = getFacilityOr404(decodeURIComponent(widgetMatch[1]));
        const summary = computeFacilityComplianceSummary(state, fac.id);
        const latestGate = state.safetyGates.filter((g) => g.facilityId === fac.id).slice(-1)[0];
        const latestBatch = state.rfnboBatches.filter((b) => b.facilityId === fac.id).slice(-1)[0];
        return sendJson(
          res,
          200,
          {
            product: 'H2SecForge',
            facilityId: fac.id,
            facilityName: fac.name,
            jurisdiction: fac.jurisdiction,
            hazardTier: fac.scope?.hazardTier,
            complianceScorePct: summary.scorePct,
            auditReady: summary.auditReady,
            safetyGateDecision: latestGate?.decision || 'PENDING',
            latestRfnboQualified: latestBatch ? latestBatch.rfnboQualified : null,
            emergencyFreeze: state.meta.emergencyFreeze.active,
            verifiedAt: new Date().toISOString(),
          },
          { 'Access-Control-Allow-Origin': '*' }
        );
      }

      // Zero-Leakage Regulator / Notified-Body Portal Auth & View
      if (method === 'POST' && pathname === '/api/v1/portal/view') {
        const body = await readJsonBody(req);
        const ver = verifyCertificate(body.token, state.signingKeys, {
          expectedPrefix: 'H2PT1',
          revokedJtis: new Set(state.revokedJtis),
        });
        if (!ver.valid) {
          return sendJson(res, 401, { error: ver.error || 'Invalid portal token', revoked: Boolean(ver.revoked) });
        }
        const tokenRec = state.portalTokens.find((t) => t.jti === ver.jti);
        if (!tokenRec || tokenRec.revoked) {
          return sendJson(res, 401, { error: 'Portal token revoked or unknown' });
        }
        if (!verifySecret(String(body.pin || ''), tokenRec.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid regulator portal PIN' });
        }
        const fac = getFacilityOr404(tokenRec.facilityId);
        const summary = computeFacilityComplianceSummary(state, fac.id);
        const controls = state.controls
          .filter((c) => c.facilityId === fac.id)
          .map((c) => ({ id: c.id, domain: c.domain, title: c.title, framework: c.framework, nonWaivable: c.nonWaivable, status: c.status, lastTestedAt: c.lastTestedAt }));
        const safetyGates = state.safetyGates
          .filter((g) => g.facilityId === fac.id)
          .map((g) => ({ id: g.id, decision: g.decision, hardBlockCount: g.hardBlockCount, riskScore: g.riskScore, evaluatedAt: g.evaluatedAt, certificateToken: g.certificateToken }));
        const rfnboBatches = state.rfnboBatches
          .filter((b) => b.facilityId === fac.id)
          .map((b) => ({ batchId: b.batchId, biddingZone: b.biddingZone, totalCarbonIntensityGPerKg: b.totalCarbonIntensityGPerKg, rfnboQualified: b.rfnboQualified, ira45vTier: b.ira45vTier, commitmentHash: b.commitmentHash, certificateToken: b.certificateToken }));
        const evidenceManifest = state.vault.items
          .filter((v) => v.facilityId === fac.id && !v.shredded)
          .map((v) => ({ id: v.id, category: v.category, filename: v.filename, sha256: v.sha256, retentionUntil: v.retentionUntil, legalHold: v.legalHold }));

        return sendJson(res, 200, {
          portalScope: 'ZERO_LEAKAGE_REGULATOR_VIEW',
          recipient: tokenRec.recipient,
          expiresAt: tokenRec.expiresAt,
          facility: {
            id: fac.id,
            name: fac.name,
            jurisdiction: fac.jurisdiction,
            facilityType: fac.facilityType,
            eicCode: fac.eicCode,
            hrsStationId: fac.hrsStationId,
            usFacilityId: fac.usFacilityId,
            electrolyzerCapacityMw: fac.electrolyzerCapacityMw,
            onSiteStorageKg: fac.onSiteStorageKg,
            scope: fac.scope,
          },
          complianceSummary: summary,
          controls,
          safetyGates,
          rfnboBatches,
          evidenceManifest,
          jwksUrl: '/.well-known/jwks.json',
        });
      }

      // Static files (non-/api routes)
      if (method === 'GET' && !pathname.startsWith('/api/')) {
        if (serveStatic(pathname, res)) return;
        return sendJson(res, 404, { error: 'Resource not found' });
      }

      // --- AUTHENTICATED API ENDPOINTS ---
      const authUser = authenticate(req, state);

      // SSE Stream (supports query ?apiKey=... for browser EventSource)
      if (method === 'GET' && pathname === '/api/v1/stream') {
        let sseAuth = authUser;
        if (!sseAuth && url.searchParams.get('apiKey')) {
          const fakeReq = { headers: { 'x-api-key': url.searchParams.get('apiKey') } };
          sseAuth = authenticate(fakeReq, state);
        }
        requireRole(sseAuth, ['admin', 'operator', 'auditor']);
        sseHub.addClient(res, url.searchParams.get('facilityId'));
        return;
      }

      // Overview
      if (method === 'GET' && pathname === '/api/v1/overview') {
        requireRole(authUser, ['admin', 'operator', 'auditor']);
        const chainStatus = verifyAuditChain(state.auditChain);
        const facilityRollups = state.facilities.map((f) => ({
          id: f.id,
          name: f.name,
          jurisdiction: f.jurisdiction,
          facilityType: f.facilityType,
          eicCode: f.eicCode,
          hazardTier: f.scope?.hazardTier,
          nis2Class: f.scope?.nis2Class,
          sevesoTier: f.scope?.sevesoTier,
          summary: computeFacilityComplianceSummary(state, f.id),
        }));
        const total45vCents = state.rfnboBatches.reduce((acc, b) => acc + BigInt(b.total45vCreditUsdCents || '0'), 0n);
        return sendJson(res, 200, {
          product: 'H2SecForge',
          version: state.meta.version,
          emergencyFreeze: state.meta.emergencyFreeze,
          kpis: {
            facilities: state.facilities.length,
            safetyGatesRun: state.safetyGates.length,
            firmwareGatesRun: state.firmwareGates.length,
            rfnboBatchesVerified: state.rfnboBatches.length,
            rfnboQualifiedCount: state.rfnboBatches.filter((b) => b.rfnboQualified).length,
            total45vCreditUsdCents: total45vCents.toString(),
            openIncidents: state.incidents.filter((i) => i.status === 'OPEN').length,
            vaultItemsActive: state.vault.items.filter((v) => !v.shredded).length,
            certificatesIssued: state.certificates.length,
            activeSigningKid: store.getActiveSigningKey().kid,
            auditChainValid: chainStatus.valid,
            auditEntries: state.auditChain.length,
          },
          facilities: facilityRollups,
        });
      }

      // Domain Validators Inspector
      if (method === 'POST' && pathname === '/api/v1/validators/inspect') {
        requireRole(authUser, ['admin', 'operator', 'auditor']);
        const body = await readJsonBody(req);
        const results = {};
        if (body.eicCode !== undefined) results.eicCode = validateEicCode(body.eicCode);
        if (body.hrsStationId !== undefined) results.hrsStationId = validateHrsStationId(body.hrsStationId);
        if (body.usFacilityId !== undefined) results.usFacilityId = validateDoeH2HubOrFrsId(body.usFacilityId);
        if (body.electrolyzerAssetId !== undefined) results.electrolyzerAssetId = validateElectrolyzerAssetId(body.electrolyzerAssetId);
        if (body.atexCertificateId !== undefined) {
          results.atex = validateAtexCertificate(body.atexCertificateId, body.atexGasGroup, body.atexTempClass);
        }
        if (body.saeProfile !== undefined) {
          results.saeJ2601 = validateSaeJ2601Profile(body.saeProfile, body.saeTelemetry || {});
        }
        return sendJson(res, 200, { results });
      }

      // Facilities list & register
      if (method === 'GET' && pathname === '/api/v1/facilities') {
        requireRole(authUser, ['admin', 'operator', 'auditor']);
        const list = state.facilities.map((f) => ({
          ...f,
          complianceSummary: computeFacilityComplianceSummary(state, f.id),
        }));
        return sendJson(res, 200, { facilities: list });
      }

      if (method === 'POST' && pathname === '/api/v1/facilities') {
        requireRole(authUser, ['admin', 'operator']);
        const body = await readJsonBody(req);
        if (!body.name) {
          return sendJson(res, 400, { error: 'Facility name is required' });
        }
        if (body.eicCode) {
          const eicRes = validateEicCode(body.eicCode);
          if (!eicRes.valid) return sendJson(res, 400, { error: eicRes.error });
        }
        if (body.hrsStationId) {
          const hrsRes = validateHrsStationId(body.hrsStationId);
          if (!hrsRes.valid) return sendJson(res, 400, { error: hrsRes.error });
        }
        if (body.usFacilityId) {
          const usRes = validateDoeH2HubOrFrsId(body.usFacilityId);
          if (!usRes.valid) return sendJson(res, 400, { error: usRes.error });
        }
        if (body.electrolyzerAssetId) {
          const elzRes = validateElectrolyzerAssetId(body.electrolyzerAssetId);
          if (!elzRes.valid) return sendJson(res, 400, { error: elzRes.error });
        }

        const fac = {
          id: body.id || generateId('fac'),
          name: String(body.name).trim(),
          jurisdiction: String(body.jurisdiction || 'EU').toUpperCase(),
          facilityType: String(body.facilityType || 'ELECTROLYZER_PLANT').toUpperCase(),
          eicCode: body.eicCode ? String(body.eicCode).toUpperCase() : null,
          hrsStationId: body.hrsStationId ? String(body.hrsStationId).toUpperCase() : null,
          usFacilityId: body.usFacilityId ? String(body.usFacilityId).toUpperCase() : null,
          electrolyzerAssetId: body.electrolyzerAssetId ? String(body.electrolyzerAssetId).toUpperCase() : null,
          electrolyzerCapacityMw: Number(body.electrolyzerCapacityMw || 0),
          onSiteStorageKg: Number(body.onSiteStorageKg || 0),
          dailyOutputKg: Number(body.dailyOutputKg || 0),
          employeeCount: Number(body.employeeCount || 0),
          annualTurnoverEur: Number(body.annualTurnoverEur || 0),
          rfnboEligible: Boolean(body.rfnboEligible),
          ira45vClaimed: Boolean(body.ira45vClaimed),
          location: body.location || '',
          createdAt: new Date().toISOString(),
        };
        fac.scope = classifyFacilityScope(fac);
        state.facilities.push(fac);
        state.controls.push(...initializeControlsForFacility(fac.id));

        const cert = signCertificate('H2SC1', { facilityId: fac.id, name: fac.name, scope: fac.scope }, store.getActiveSigningKey());
        store.recordCertificate(cert);
        appendAuditEntry(state.auditChain, {
          actor: authUser.label,
          role: authUser.role,
          action: 'FACILITY_REGISTERED',
          resourceType: 'facility',
          resourceId: fac.id,
          summary: `Registered ${fac.name} (${fac.scope.hazardTier}, ${fac.scope.nis2Class})`,
        });
        store.save();
        sseHub.broadcast('facility.registered', { facilityId: fac.id, name: fac.name, hazardTier: fac.scope.hazardTier });
        return sendJson(res, 201, { facility: fac, certificate: cert });
      }

      // Facility sub-routes
      const facSubMatch = /^\/api\/v1\/facilities\/([^/]+)\/(.+)$/.exec(pathname);
      if (facSubMatch) {
        const facId = decodeURIComponent(facSubMatch[1]);
        const subPath = facSubMatch[2];
        const fac = getFacilityOr404(facId);

        // Safety-PLC / ATEX / SAE J2601 Gate
        if (method === 'POST' && subPath === 'safety-gate') {
          requireRole(authUser, ['admin', 'operator']);
          const body = await readJsonBody(req);
          const gate = evaluateSafetyGate(fac, { ...body, evaluatedBy: body.evaluatedBy || authUser.label });
          const cert = signCertificate(
            'H2SG1',
            { gateId: gate.id, facilityId: fac.id, decision: gate.decision, hardBlockCount: gate.hardBlockCount, riskScore: gate.riskScore },
            store.getActiveSigningKey()
          );
          gate.certificateToken = cert.token;
          state.safetyGates.push(gate);
          store.recordCertificate(cert);
          appendAuditEntry(state.auditChain, {
            actor: authUser.label,
            role: authUser.role,
            action: 'SAFETY_GATE_EVALUATED',
            resourceType: 'safety_gate',
            resourceId: gate.id,
            summary: `${fac.name}: ${gate.decision} (${gate.hardBlockCount} hard blocks)`,
          });
          store.save();
          sseHub.broadcast('safety_gate.evaluated', { facilityId: fac.id, gateId: gate.id, decision: gate.decision, hardBlockCount: gate.hardBlockCount });
          if (gate.decision === 'BLOCKED') {
            await dispatchWebhookEvent(state, 'safety_gate.blocked', { facilityId: fac.id, gateId: gate.id, hardBlocks: gate.hardBlocks }, webhookOptions);
            store.save();
          }
          return sendJson(res, gate.httpStatus, { gate, certificate: cert });
        }

        // Signed Firmware OTA Gate
        if (method === 'POST' && subPath === 'firmware-gate') {
          requireRole(authUser, ['admin', 'operator']);
          const body = await readJsonBody(req);
          const gate = evaluateFirmwareGate(state, fac, body);
          const cert = signCertificate(
            'H2FW1',
            { gateId: gate.id, facilityId: fac.id, targetAssetId: gate.targetAssetId, firmwareVersion: gate.firmwareVersion, decision: gate.decision, sha256Digest: gate.sha256Digest },
            store.getActiveSigningKey()
          );
          gate.certificateToken = cert.token;
          state.firmwareGates.push(gate);
          store.recordCertificate(cert);
          appendAuditEntry(state.auditChain, {
            actor: authUser.label,
            role: authUser.role,
            action: 'FIRMWARE_GATE_EVALUATED',
            resourceType: 'firmware_gate',
            resourceId: gate.id,
            summary: `${gate.targetAssetId} v${gate.firmwareVersion}: ${gate.decision}`,
          });
          store.save();
          sseHub.broadcast('firmware_gate.evaluated', { facilityId: fac.id, gateId: gate.id, decision: gate.decision });
          if (gate.decision === 'BLOCKED') {
            await dispatchWebhookEvent(state, 'firmware_gate.blocked', { facilityId: fac.id, gateId: gate.id, blocks: gate.blocks }, webhookOptions);
            store.save();
          }
          return sendJson(res, gate.httpStatus, { gate, certificate: cert });
        }

        // RFNBO / IRA 45V Telemetry Integrity Batches
        if (method === 'GET' && subPath === 'rfnbo-batches') {
          requireRole(authUser, ['admin', 'operator', 'auditor']);
          return sendJson(res, 200, { batches: state.rfnboBatches.filter((b) => b.facilityId === fac.id) });
        }

        if (method === 'POST' && subPath === 'rfnbo-batches') {
          requireRole(authUser, ['admin', 'operator']);
          const body = await readJsonBody(req);
          const batch = evaluateRfnboBatch(fac, body);
          const cert = signCertificate(
            'H2RF1',
            {
              batchId: batch.batchId,
              facilityId: fac.id,
              rfnboQualified: batch.rfnboQualified,
              ira45vTier: batch.ira45vTier,
              totalCarbonIntensityGPerKg: batch.totalCarbonIntensityGPerKg,
              total45vCreditUsdCents: batch.total45vCreditUsdCents,
              commitmentHash: batch.commitmentHash,
            },
            store.getActiveSigningKey()
          );
          batch.certificateToken = cert.token;
          state.rfnboBatches.push(batch);
          store.recordCertificate(cert);
          appendAuditEntry(state.auditChain, {
            actor: authUser.label,
            role: authUser.role,
            action: 'RFNBO_BATCH_VERIFIED',
            resourceType: 'rfnbo_batch',
            resourceId: batch.batchId,
            summary: `CI=${batch.totalCarbonIntensityGPerKg}g/kg RFNBO=${batch.rfnboQualified} 45V=${batch.ira45vTier}`,
          });
          store.save();
          sseHub.broadcast('rfnbo.verified', { facilityId: fac.id, batchId: batch.batchId, rfnboQualified: batch.rfnboQualified });
          return sendJson(res, 201, { batch, certificate: cert });
        }

        // Incidents Studio
        if (method === 'GET' && subPath === 'incidents') {
          requireRole(authUser, ['admin', 'operator', 'auditor']);
          return sendJson(res, 200, { incidents: state.incidents.filter((i) => i.facilityId === fac.id) });
        }

        if (method === 'POST' && subPath === 'incidents') {
          requireRole(authUser, ['admin', 'operator']);
          const body = await readJsonBody(req);
          const incident = buildIncidentRecord(fac, { ...body, reportedBy: body.reportedBy || authUser.label });
          const cert = signCertificate(
            'H2IN1',
            { incidentId: incident.id, facilityId: fac.id, severity: incident.severity, deadlines: incident.deadlines, totalUsdCents: incident.exposure.totalUsdCents },
            store.getActiveSigningKey()
          );
          incident.certificateToken = cert.token;
          state.incidents.push(incident);
          store.recordCertificate(cert);
          appendAuditEntry(state.auditChain, {
            actor: authUser.label,
            role: authUser.role,
            action: 'INCIDENT_DECLARED',
            resourceType: 'incident',
            resourceId: incident.id,
            summary: `${incident.severity}: ${incident.title}`,
          });
          store.save();
          sseHub.broadcast('incident.declared', { facilityId: fac.id, incidentId: incident.id, severity: incident.severity });
          await dispatchWebhookEvent(state, 'incident.declared', { facilityId: fac.id, incidentId: incident.id, severity: incident.severity, exposure: incident.exposure }, webhookOptions);
          store.save();
          return sendJson(res, 201, { incident, certificate: cert });
        }

        // Controls
        if (method === 'GET' && subPath === 'controls') {
          requireRole(authUser, ['admin', 'operator', 'auditor']);
          const controls = state.controls.filter((c) => c.facilityId === fac.id);
          const summary = computeFacilityComplianceSummary(state, fac.id);
          return sendJson(res, 200, { summary, controls });
        }

        const ctrlMatch = /^controls\/([^/]+)$/.exec(subPath);
        if (method === 'PATCH' && ctrlMatch) {
          requireRole(authUser, ['admin', 'operator']);
          const controlId = decodeURIComponent(ctrlMatch[1]);
          const body = await readJsonBody(req);
          const { control, regressionDetected } = updateControlAssessment(state, fac.id, controlId, {
            ...body,
            testedBy: body.testedBy || authUser.label,
          });
          appendAuditEntry(state.auditChain, {
            actor: authUser.label,
            role: authUser.role,
            action: regressionDetected ? 'CONTROL_AUDIT_REGRESSION' : 'CONTROL_ASSESSED',
            resourceType: 'control',
            resourceId: `${fac.id}:${controlId}`,
            summary: `${controlId} -> ${control.status}${regressionDetected ? ' [REGRESSION ALERT]' : ''}`,
          });
          store.save();
          sseHub.broadcast('control.updated', { facilityId: fac.id, controlId, status: control.status, regressionDetected });
          return sendJson(res, 200, { control, regressionDetected, summary: computeFacilityComplianceSummary(state, fac.id) });
        }

        // Risk Waivers (blocked on Non-Waivable Safety Invariants H2-01..H2-04)
        if (method === 'POST' && subPath === 'waivers') {
          requireRole(authUser, ['admin']);
          const body = await readJsonBody(req);
          const waiver = createRiskWaiver(state, { ...body, facilityId: fac.id, approvedBy: body.approvedBy || authUser.label });
          const cert = signCertificate(
            'H2WV1',
            { waiverId: waiver.id, facilityId: fac.id, controlId: waiver.controlId, expiresAt: waiver.expiresAt },
            store.getActiveSigningKey()
          );
          waiver.certificateToken = cert.token;
          store.recordCertificate(cert);
          appendAuditEntry(state.auditChain, {
            actor: authUser.label,
            role: authUser.role,
            action: 'WAIVER_ISSUED',
            resourceType: 'waiver',
            resourceId: waiver.id,
            summary: `Waived ${waiver.controlId} until ${waiver.expiresAt}`,
          });
          store.save();
          return sendJson(res, 201, { waiver, certificate: cert });
        }

        // OEM / EPC Vendor Attestation
        if (method === 'POST' && subPath === 'vendors') {
          requireRole(authUser, ['admin', 'operator']);
          const body = await readJsonBody(req);
          if (!body.vendorName) return sendJson(res, 400, { error: 'vendorName is required' });
          const vendor = {
            id: generateId('vnd'),
            facilityId: fac.id,
            vendorName: body.vendorName,
            equipmentType: body.equipmentType || 'ELECTROLYZER_OEM',
            iec62443Certified: Boolean(body.iec62443Certified),
            sbomDelivered: Boolean(body.sbomDelivered),
            atexGroupIicCertified: Boolean(body.atexGroupIicCertified),
            remoteBackdoorFreeAttested: Boolean(body.remoteBackdoorFreeAttested),
            attestedAt: new Date().toISOString(),
          };
          const cert = signCertificate(
            'H2VN1',
            { vendorId: vendor.id, facilityId: fac.id, vendorName: vendor.vendorName, iec62443Certified: vendor.iec62443Certified, atexGroupIicCertified: vendor.atexGroupIicCertified },
            store.getActiveSigningKey()
          );
          vendor.certificateToken = cert.token;
          state.vendors.push(vendor);
          store.recordCertificate(cert);
          appendAuditEntry(state.auditChain, {
            actor: authUser.label,
            role: authUser.role,
            action: 'VENDOR_ATTESTED',
            resourceType: 'vendor',
            resourceId: vendor.id,
            summary: `Vendor ${vendor.vendorName} attested for ${fac.name}`,
          });
          store.save();
          return sendJson(res, 201, { vendor, certificate: cert });
        }

        // Signed Audit Pack (H2PA1)
        if (method === 'POST' && subPath === 'audit-pack') {
          requireRole(authUser, ['admin', 'operator']);
          const summary = computeFacilityComplianceSummary(state, fac.id);
          const chainCheck = verifyAuditChain(state.auditChain);
          const cert = signCertificate(
            'H2PA1',
            {
              facilityId: fac.id,
              facilityName: fac.name,
              eicCode: fac.eicCode,
              hazardTier: fac.scope?.hazardTier,
              complianceScorePct: summary.scorePct,
              auditReady: summary.auditReady,
              controlsPassed: summary.passed,
              totalControls: summary.totalControls,
              auditHeadHash: chainCheck.headHash,
            },
            store.getActiveSigningKey()
          );
          store.recordCertificate(cert);
          appendAuditEntry(state.auditChain, {
            actor: authUser.label,
            role: authUser.role,
            action: 'AUDIT_PACK_ISSUED',
            resourceType: 'audit_pack',
            resourceId: cert.jti,
            summary: `Issued H2PA1 Audit Pack for ${fac.name} (score=${summary.scorePct}%, ready=${summary.auditReady})`,
          });
          store.save();
          return sendJson(res, 201, { summary, certificate: cert });
        }

        // Printable A4 HTML Dossier
        if (method === 'GET' && subPath === 'dossier.html') {
          requireRole(authUser, ['admin', 'operator', 'auditor']);
          const latestPack = state.certificates.filter((c) => c.certType === 'H2PA1' && c.resourceId === fac.id).slice(-1)[0] || null;
          const { html, cspHeader } = renderPrintableDossierHtml(state, fac, latestPack);
          return sendText(res, 200, html, 'text/html; charset=utf-8', {
            'Content-Security-Policy': cspHeader,
            'X-Frame-Options': 'DENY',
          });
        }
      }

      // CSV Exports
      if (method === 'GET' && pathname === '/api/v1/exports/controls.csv') {
        requireRole(authUser, ['admin', 'operator', 'auditor']);
        const csv = exportControlsCsv(state, url.searchParams.get('facilityId'));
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="h2secforge-controls.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/v1/exports/rfnbo.csv') {
        requireRole(authUser, ['admin', 'operator', 'auditor']);
        const csv = exportRfnboBatchesCsv(state, url.searchParams.get('facilityId'));
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="h2secforge-rfnbo-45v.csv"',
        });
      }

      // Vault Endpoints
      if (method === 'GET' && pathname === '/api/v1/vault/evidence') {
        requireRole(authUser, ['admin', 'operator', 'auditor']);
        const fid = url.searchParams.get('facilityId');
        const items = state.vault.items
          .filter((i) => !fid || i.facilityId === fid)
          .map(sanitizeVaultItem);
        return sendJson(res, 200, { activeKekId: state.vault.activeKekId, items });
      }

      if (method === 'POST' && pathname === '/api/v1/vault/evidence') {
        requireRole(authUser, ['admin', 'operator']);
        const body = await readJsonBody(req);
        getFacilityOr404(body.facilityId);
        const stored = storeVaultEvidence(state, { ...body, uploadedBy: body.uploadedBy || authUser.label });
        appendAuditEntry(state.auditChain, {
          actor: authUser.label,
          role: authUser.role,
          action: 'VAULT_EVIDENCE_STORED',
          resourceType: 'vault',
          resourceId: stored.id,
          summary: `Stored AES-256-GCM evidence ${stored.filename} (${stored.retentionDays}d retention)`,
        });
        store.save();
        return sendJson(res, 201, { evidence: stored });
      }

      if (method === 'POST' && pathname === '/api/v1/vault/rotate-kek') {
        requireRole(authUser, ['admin']);
        const result = rotateVaultKek(state);
        appendAuditEntry(state.auditChain, {
          actor: authUser.label,
          role: authUser.role,
          action: 'VAULT_KEK_ROTATED',
          resourceType: 'vault',
          resourceId: result.activeKekId,
          summary: `Rotated KEK ${result.previousKekId} -> ${result.activeKekId} (${result.rewrappedCount} items re-wrapped)`,
        });
        store.save();
        return sendJson(res, 200, result);
      }

      const vaultItemMatch = /^\/api\/v1\/vault\/evidence\/([^/]+)(?:\/(legal-hold|shred))?$/.exec(pathname);
      if (vaultItemMatch) {
        const evdId = decodeURIComponent(vaultItemMatch[1]);
        const action = vaultItemMatch[2];
        if (method === 'GET' && !action) {
          requireRole(authUser, ['admin', 'operator', 'auditor']);
          const item = retrieveVaultEvidence(state, evdId);
          return sendJson(res, 200, item);
        }
        if (method === 'PATCH' && action === 'legal-hold') {
          requireRole(authUser, ['admin']);
          const body = await readJsonBody(req);
          const updated = setVaultLegalHold(state, evdId, Boolean(body.legalHold));
          appendAuditEntry(state.auditChain, {
            actor: authUser.label,
            role: authUser.role,
            action: 'VAULT_LEGAL_HOLD_UPDATED',
            resourceType: 'vault',
            resourceId: evdId,
            summary: `Legal hold set to ${updated.legalHold}`,
          });
          store.save();
          return sendJson(res, 200, { evidence: updated });
        }
        if (method === 'POST' && action === 'shred') {
          requireRole(authUser, ['admin']);
          const body = await readJsonBody(req);
          const shredded = shredVaultEvidence(state, evdId, body);
          appendAuditEntry(state.auditChain, {
            actor: authUser.label,
            role: authUser.role,
            action: 'VAULT_EVIDENCE_SHREDDED',
            resourceType: 'vault',
            resourceId: evdId,
            summary: `Dual-control 2FA shred executed: ${body.reason}`,
          });
          store.save();
          return sendJson(res, 200, { evidence: shredded });
        }
      }

      // Ed25519 Signing Key Rotation
      if (method === 'POST' && pathname === '/api/v1/keys/rotate') {
        requireRole(authUser, ['admin']);
        const newKey = store.rotateSigningKey();
        appendAuditEntry(state.auditChain, {
          actor: authUser.label,
          role: authUser.role,
          action: 'SIGNING_KEY_ROTATED',
          resourceType: 'jwks',
          resourceId: newKey.kid,
          summary: `Rotated active Ed25519 key to ${newKey.kid}`,
        });
        store.save();
        return sendJson(res, 200, { activeKid: newKey.kid, totalKeysInJwks: state.signingKeys.length });
      }

      // Global Emergency Plant Change Freeze Kill-Switch
      if (method === 'POST' && pathname === '/api/v1/emergency-freeze') {
        requireRole(authUser, ['admin']);
        const body = await readJsonBody(req);
        const active = Boolean(body.active);
        state.meta.emergencyFreeze = {
          active,
          reason: active ? body.reason || 'Hydrogen leak / cyber anomaly emergency freeze' : null,
          activatedBy: authUser.label,
          activatedAt: new Date().toISOString(),
        };
        appendAuditEntry(state.auditChain, {
          actor: authUser.label,
          role: authUser.role,
          action: active ? 'EMERGENCY_FREEZE_ACTIVATED' : 'EMERGENCY_FREEZE_CLEARED',
          resourceType: 'system',
          summary: active ? state.meta.emergencyFreeze.reason : 'Emergency plant freeze lifted',
        });
        store.save();
        sseHub.broadcast('emergency_freeze.changed', state.meta.emergencyFreeze);
        await dispatchWebhookEvent(state, 'emergency_freeze.changed', state.meta.emergencyFreeze, webhookOptions);
        store.save();
        return sendJson(res, 200, { emergencyFreeze: state.meta.emergencyFreeze });
      }

      // Portal Token Issue & Revoke
      if (method === 'POST' && pathname === '/api/v1/portal/tokens') {
        requireRole(authUser, ['admin']);
        const body = await readJsonBody(req);
        const fac = getFacilityOr404(body.facilityId);
        const pin = String(body.pin || '');
        if (pin.length < 6) return sendJson(res, 400, { error: 'Regulator portal PIN must be at least 6 characters' });
        const ttlHours = Math.min(720, Math.max(1, Number(body.ttlHours || 72)));
        const expiresAt = new Date(Date.now() + ttlHours * 3600_000).toISOString();
        const cert = signCertificate(
          'H2PT1',
          { facilityId: fac.id, recipient: body.recipient || 'Notified-Body / NIS2 Inspector', expiresAt },
          store.getActiveSigningKey()
        );
        state.portalTokens.push({
          jti: cert.jti,
          facilityId: fac.id,
          recipient: body.recipient || 'Notified-Body / NIS2 Inspector',
          pinHash: hashSecret(pin),
          expiresAt,
          revoked: false,
          createdAt: new Date().toISOString(),
        });
        appendAuditEntry(state.auditChain, {
          actor: authUser.label,
          role: authUser.role,
          action: 'PORTAL_TOKEN_ISSUED',
          resourceType: 'portal',
          resourceId: cert.jti,
          summary: `Issued H2PT1 regulator token for ${fac.name}`,
        });
        store.save();
        return sendJson(res, 201, { token: cert.token, jti: cert.jti, expiresAt, facilityId: fac.id });
      }

      const revokePortalMatch = /^\/api\/v1\/portal\/tokens\/([^/]+)\/revoke$/.exec(pathname);
      if (method === 'POST' && revokePortalMatch) {
        requireRole(authUser, ['admin']);
        const jti = decodeURIComponent(revokePortalMatch[1]);
        const rec = state.portalTokens.find((t) => t.jti === jti);
        if (!rec) return sendJson(res, 404, { error: `Portal token ${jti} not found` });
        rec.revoked = true;
        if (!state.revokedJtis.includes(jti)) state.revokedJtis.push(jti);
        appendAuditEntry(state.auditChain, {
          actor: authUser.label,
          role: authUser.role,
          action: 'PORTAL_TOKEN_REVOKED',
          resourceType: 'portal',
          resourceId: jti,
          summary: `Revoked H2PT1 portal token ${jti}`,
        });
        store.save();
        return sendJson(res, 200, { revoked: true, jti });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/v1/webhooks') {
        requireRole(authUser, ['admin', 'operator', 'auditor']);
        return sendJson(res, 200, {
          webhooks: state.webhooks.map(redactWebhook),
          recentDeliveries: state.webhookDeliveries.slice(-20).reverse(),
        });
      }

      if (method === 'POST' && pathname === '/api/v1/webhooks') {
        requireRole(authUser, ['admin', 'operator']);
        const body = await readJsonBody(req);
        const created = registerWebhook(state, body, webhookOptions);
        appendAuditEntry(state.auditChain, {
          actor: authUser.label,
          role: authUser.role,
          action: 'WEBHOOK_REGISTERED',
          resourceType: 'webhook',
          resourceId: created.id,
          summary: `Registered webhook ${created.url}`,
        });
        store.save();
        return sendJson(res, 201, { webhook: created });
      }

      const rotateWhMatch = /^\/api\/v1\/webhooks\/([^/]+)\/rotate$/.exec(pathname);
      if (method === 'POST' && rotateWhMatch) {
        requireRole(authUser, ['admin']);
        const whId = decodeURIComponent(rotateWhMatch[1]);
        const body = await readJsonBody(req);
        const rotated = rotateWebhookSecret(state, whId, body.graceMinutes);
        appendAuditEntry(state.auditChain, {
          actor: authUser.label,
          role: authUser.role,
          action: 'WEBHOOK_SECRET_ROTATED',
          resourceType: 'webhook',
          resourceId: whId,
          summary: `Rotated webhook secret with grace window`,
        });
        store.save();
        return sendJson(res, 200, { webhook: rotated });
      }

      // Audit Chain Verify
      if (method === 'GET' && pathname === '/api/v1/audit/verify') {
        requireRole(authUser, ['admin', 'operator', 'auditor']);
        const status = verifyAuditChain(state.auditChain);
        return sendJson(res, status.valid ? 200 : 500, {
          ...status,
          recentEntries: state.auditChain.slice(-25).reverse(),
        });
      }

      return sendJson(res, 404, { error: `Unknown API route: ${method} ${pathname}` });
    } catch (err) {
      const code = err.statusCode || 500;
      sendJson(res, code, { error: err.message || 'Internal server error' });
    }
  });

  return {
    server,
    store,
    sseHub,
    listen(port = 4160, host = '127.0.0.1') {
      return new Promise((resolve) => {
        server.listen(port, host, () => {
          const addr = server.address();
          resolve({ port: addr.port, host: addr.address, url: `http://${addr.address}:${addr.port}` });
        });
      });
    },
    close() {
      sseHub.closeAll();
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

// Standalone entrypoint when executed directly (`node src/server.js`)
const isDirectRun = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirectRun) {
  const port = Number(process.env.PORT || 4160);
  const host = process.env.HOST || '0.0.0.0';
  const app = createApp();
  app.listen(port, host).then(({ url }) => {
    console.log(`[H2SecForge v1.0.0] Hydrogen OT Compliance Studio listening at ${url}`);
    console.log(`[H2SecForge] Operator Studio: ${url}/  | Regulator Portal: ${url}/portal.html  | OpenAPI: ${url}/api/v1/openapi.json`);
  });
}
