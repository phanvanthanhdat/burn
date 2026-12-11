'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { buildInitialState } = require('./seed');
const {
  assertNoPrototypePollution,
  authenticateActor,
  hasPermission,
  canAccessRegion,
  getJwksDocument,
  rotateSigningKey,
  verifyPortalToken,
  verifyAuditChain,
  appendAudit,
} = require('./security');
const {
  createError,
  getDeviceOrThrow,
  createDevice,
  updateDeviceControl,
  createRiskHazard,
  updateRiskHazard,
  certifyRiskHazard,
  createSoftwareRelease,
  updateSoftwareSoup,
  certifySoftwareRelease,
  createVigilanceReport,
  updateVigilanceReport,
  closeVigilanceReport,
  createPsur,
  certifyPsur,
  createClinicalEvaluation,
  certifyClinicalEvaluation,
  createWaiverRequest,
  approveWaiver,
  revokeWaiver,
  evaluateDeviceReleaseGate,
  certifyDeviceTechFile,
  setInspectionFreeze,
  runPostureRadar,
  createPortalInvite,
  loginPortalInvite,
  revokePortalInvite,
  getPortalDeviceView,
  submitPortalObservation,
  getOverview,
  getCompiledEudamed,
  getCompiledFda510k,
  storeDeviceEvidence,
} = require('./compliance-engine');
const {
  validateUdiDi,
  validateBasicUdiDi,
  validateEudamedSrn,
  validateFdaSubmissionId,
  scanDeviceTextForPhi,
  classifyMedicalDevice,
  evaluateIso14971Risk,
  computeRegulatoryExposure,
} = require('./mdr-engine');
const {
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
  exportDevicesCsv,
  exportRisksCsv,
  exportVigilanceCsv,
  exportTechFileDossierHtml,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const CSP_HEADER =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

function setSecurityHeaders(res) {
  res.setHeader('Content-Security-Policy', CSP_HEADER);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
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

function sendText(res, status, contentType, text) {
  setSecurityHeaders(res);
  const buf = Buffer.from(text, 'utf8');
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
  });
  res.end(buf);
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(createError(413, 'PAYLOAD_TOO_LARGE', 'Request payload exceeds 1MB limit'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err && err.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(err);
        reject(createError(400, 'INVALID_JSON', 'Malformed JSON request body'));
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, filename, contentType) {
  const fullPath = path.join(PUBLIC_DIR, filename);
  if (!fs.existsSync(fullPath)) {
    return sendJson(res, 404, { error: 'NOT_FOUND', message: 'Static asset not found' });
  }
  const content = fs.readFileSync(fullPath);
  setSecurityHeaders(res);
  res.writeHead(200, {
    'Content-Type': contentType,
    'Content-Length': content.length,
  });
  res.end(content);
}

function createMdrForgeServer(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'mdrforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const store = new AtomicStore(dataFile, buildInitialState);
  const sseHub = new SseHub();

  function requireAuth(req, permission) {
    const apiKey = req.headers['x-api-key'] || '';
    const actor = authenticateActor(store.getState(), apiKey);
    if (!actor) throw createError(401, 'UNAUTHORIZED', 'Valid X-API-Key header required');
    if (permission && !hasPermission(actor, permission)) {
      throw createError(403, 'FORBIDDEN', `Role "${actor.role}" lacks permission "${permission}"`);
    }
    return actor;
  }

  function requirePortalAuth(req) {
    const header = String(req.headers.authorization || '');
    const token = header.startsWith('Bearer ') ? header.slice(7).trim() : String(req.headers['x-portal-token'] || '').trim();
    const check = verifyPortalToken(store.getState(), token);
    if (!check.valid) {
      throw createError(401, 'PORTAL_UNAUTHORIZED', `External portal auth failed: ${check.reason}`);
    }
    return check;
  }

  async function notifyChange(eventName, payload, regionScope = 'ALL') {
    sseHub.broadcast(eventName, payload, regionScope);
    await emitWebhookEvent(store.getState(), eventName, payload, { allowLoopback: allowLoopbackWebhooks });
    store.save();
  }

  const server = http.createServer(async (req, res) => {
    try {
      const parsedUrl = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
      const pathname = parsedUrl.pathname;
      const method = req.method.toUpperCase();

      // Static UI Assets
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, 'index.html', 'text/html; charset=utf-8');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStaticFile(res, 'portal.html', 'text/html; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/styles.css') {
        return serveStaticFile(res, 'styles.css', 'text/css; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/app.js') {
        return serveStaticFile(res, 'app.js', 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/portal.js') {
        return serveStaticFile(res, 'portal.js', 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/widget.js') {
        return serveStaticFile(res, 'widget.js', 'application/javascript; charset=utf-8');
      }

      // Public Health, JWKS, Metrics & Widget Posture
      if (method === 'GET' && pathname === '/api/health') {
        const state = store.getState();
        const audit = verifyAuditChain(state.auditLog);
        return sendJson(res, 200, {
          status: 'ok',
          product: 'MDRForge',
          version: '1.0.0',
          devices: (state.devices || []).length,
          auditChainValid: audit.valid,
          auditEntries: audit.count,
          inspectionFreeze: Boolean(
            state.governance && state.governance.inspectionFreeze && state.governance.inspectionFreeze.active
          ),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwksDocument(store.getState()));
      }

      if (method === 'GET' && pathname === '/metrics') {
        const state = store.getState();
        const devices = state.devices || [];
        const gates = devices.map((d) => evaluateDeviceReleaseGate(state, d.id, null));
        const passed = gates.filter((g) => g.decision === 'PASS').length;
        const blocked = gates.filter((g) => g.decision !== 'PASS').length;
        const openVig = (state.vigilanceReports || []).filter((v) => v.status !== 'CLOSED').length;
        const freeze = state.governance && state.governance.inspectionFreeze && state.governance.inspectionFreeze.active ? 1 : 0;
        const metricsText = [
          '# HELP mdrforge_devices_total Total registered medical devices & SaMD',
          '# TYPE mdrforge_devices_total gauge',
          `mdrforge_devices_total ${devices.length}`,
          '# HELP mdrforge_devices_passed Total devices passing EU MDR / FDA QMSR release gate',
          '# TYPE mdrforge_devices_passed gauge',
          `mdrforge_devices_passed ${passed}`,
          '# HELP mdrforge_devices_blocked Total devices blocked at release gate',
          '# TYPE mdrforge_devices_blocked gauge',
          `mdrforge_devices_blocked ${blocked}`,
          '# HELP mdrforge_vigilance_open Open EU MDR Art. 87 / FDA 21 CFR 803 vigilance reports',
          '# TYPE mdrforge_vigilance_open gauge',
          `mdrforge_vigilance_open ${openVig}`,
          '# HELP mdrforge_inspection_freeze_active Global NB/FDA Inspection Freeze flag',
          '# TYPE mdrforge_inspection_freeze_active gauge',
          `mdrforge_inspection_freeze_active ${freeze}`,
        ].join('\n') + '\n';
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', metricsText);
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const state = store.getState();
        const deviceId = parsedUrl.searchParams.get('deviceId');
        const device = deviceId
          ? (state.devices || []).find((d) => d.id === deviceId)
          : (state.devices || [])[0];
        if (!device) return sendJson(res, 404, { error: 'DEVICE_NOT_FOUND', message: 'Device not found' });
        const gate = evaluateDeviceReleaseGate(state, device.id, null);
        return sendJson(res, 200, {
          product: 'MDRForge',
          deviceId: device.id,
          deviceName: device.name,
          euMdrClass: device.classification.euMdrClass,
          fdaClass: device.classification.fdaClass,
          iec62304Class: device.classification.iec62304Class,
          decision: gate.decision,
          readinessPct: gate.readinessPct,
          certified: device.techFileStatus === 'CERTIFIED',
        });
      }

      // Utility Validators (Public / Auth-free deterministic checks)
      if (method === 'POST' && pathname === '/api/tools/validate') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, {
          udiDi: body.udiDi ? validateUdiDi(body.udiDi) : null,
          basicUdiDi: body.basicUdiDi ? validateBasicUdiDi(body.basicUdiDi) : null,
          eudamedSrn: body.eudamedSrn ? validateEudamedSrn(body.eudamedSrn) : null,
          fdaSubmissionId: body.fdaSubmissionId ? validateFdaSubmissionId(body.fdaSubmissionId) : null,
          phiScan: body.text !== undefined ? scanDeviceTextForPhi(body.text) : null,
          classification: body.classify ? classifyMedicalDevice(body.classify) : null,
          riskMatrix: body.risk ? evaluateIso14971Risk(body.risk) : null,
          exposure: body.exposure ? computeRegulatoryExposure(body.exposure) : null,
        });
      }

      // Live SSE Events
      if (method === 'GET' && pathname === '/api/events') {
        const apiKey = req.headers['x-api-key'] || parsedUrl.searchParams.get('apiKey') || '';
        const actor = authenticateActor(store.getState(), apiKey);
        if (!actor) throw createError(401, 'UNAUTHORIZED', 'Valid API key required for SSE stream');
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, actor);
        return;
      }

      // Overview
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, 'overview:read');
        return sendJson(res, 200, getOverview(store.getState(), actor));
      }

      // Devices & Technical Files
      if (method === 'GET' && pathname === '/api/devices') {
        const actor = requireAuth(req, 'devices:read');
        const state = store.getState();
        const devices = (state.devices || [])
          .filter((d) => canAccessRegion(actor, d.region))
          .map((d) => ({
            ...d,
            gate: evaluateDeviceReleaseGate(state, d.id, actor),
          }));
        return sendJson(res, 200, { devices });
      }

      if (method === 'POST' && pathname === '/api/devices') {
        const actor = requireAuth(req, 'devices:write');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => createDevice(st, body, actor));
        await notifyChange('device.created', { deviceId: result.device.id, name: result.device.name }, result.device.region);
        return sendJson(res, 201, result);
      }

      const deviceGateMatch = pathname.match(/^\/api\/devices\/([^/]+)\/release-gate$/);
      if (method === 'GET' && deviceGateMatch) {
        const actor = requireAuth(req, 'devices:read');
        const gate = evaluateDeviceReleaseGate(store.getState(), deviceGateMatch[1], actor);
        return sendJson(res, 200, gate);
      }

      const deviceCertMatch = pathname.match(/^\/api\/devices\/([^/]+)\/certify$/);
      if (method === 'POST' && deviceCertMatch) {
        const actor = requireAuth(req, 'techfile:certify');
        const body = await readJsonBody(req);
        const gate = store.mutate((st) => certifyDeviceTechFile(st, deviceCertMatch[1], body, actor));
        await notifyChange('techfile.certified', { deviceId: gate.deviceId, kid: gate.techFileCert.kid }, gate.region);
        return sendJson(res, 200, gate);
      }

      const deviceControlsMatch = pathname.match(/^\/api\/devices\/([^/]+)\/controls$/);
      if (method === 'GET' && deviceControlsMatch) {
        const actor = requireAuth(req, 'controls:read');
        const device = getDeviceOrThrow(store.getState(), deviceControlsMatch[1], actor);
        const controls = (store.getState().controls || []).filter((c) => c.deviceId === device.id);
        return sendJson(res, 200, { deviceId: device.id, controls });
      }

      const deviceCtrlPatchMatch = pathname.match(/^\/api\/devices\/([^/]+)\/controls\/([^/]+)$/);
      if (method === 'PATCH' && deviceCtrlPatchMatch) {
        const actor = requireAuth(req, 'controls:write');
        const body = await readJsonBody(req);
        const ctrl = store.mutate((st) =>
          updateDeviceControl(st, deviceCtrlPatchMatch[1], decodeURIComponent(deviceCtrlPatchMatch[2]), body, actor)
        );
        await notifyChange('control.updated', { deviceId: ctrl.deviceId, code: ctrl.code, status: ctrl.status }, 'ALL');
        return sendJson(res, 200, ctrl);
      }

      const eudamedMatch = pathname.match(/^\/api\/devices\/([^/]+)\/eudamed$/);
      if (method === 'GET' && eudamedMatch) {
        const actor = requireAuth(req, 'exports:read');
        return sendJson(res, 200, getCompiledEudamed(store.getState(), eudamedMatch[1], actor));
      }

      const fda510kMatch = pathname.match(/^\/api\/devices\/([^/]+)\/fda-510k$/);
      if (method === 'GET' && fda510kMatch) {
        const actor = requireAuth(req, 'exports:read');
        return sendJson(res, 200, getCompiledFda510k(store.getState(), fda510kMatch[1], actor));
      }

      const dossierMatch = pathname.match(/^\/api\/devices\/([^/]+)\/dossier\.html$/);
      if (method === 'GET' && dossierMatch) {
        const actor = requireAuth(req, 'exports:read');
        const html = exportTechFileDossierHtml(store.getState(), dossierMatch[1], actor);
        return sendText(res, 200, 'text/html; charset=utf-8', html);
      }

      // ISO 14971 Risks
      if (method === 'GET' && pathname === '/api/risks') {
        const actor = requireAuth(req, 'risks:read');
        const deviceId = parsedUrl.searchParams.get('deviceId');
        const risks = (store.getState().risks || []).filter(
          (r) => canAccessRegion(actor, r.region) && (!deviceId || r.deviceId === deviceId)
        );
        return sendJson(res, 200, { risks });
      }

      if (method === 'POST' && pathname === '/api/risks') {
        const actor = requireAuth(req, 'risks:write');
        const body = await readJsonBody(req);
        const risk = store.mutate((st) => createRiskHazard(st, body, actor));
        await notifyChange('risk.created', { riskId: risk.id, deviceId: risk.deviceId }, risk.region);
        return sendJson(res, 201, risk);
      }

      const riskPatchMatch = pathname.match(/^\/api\/risks\/([^/]+)$/);
      if (method === 'PATCH' && riskPatchMatch) {
        const actor = requireAuth(req, 'risks:write');
        const body = await readJsonBody(req);
        const risk = store.mutate((st) => updateRiskHazard(st, riskPatchMatch[1], body, actor));
        await notifyChange('risk.updated', { riskId: risk.id, postZone: risk.assessment.postZone }, risk.region);
        return sendJson(res, 200, risk);
      }

      const riskCertMatch = pathname.match(/^\/api\/risks\/([^/]+)\/certify$/);
      if (method === 'POST' && riskCertMatch) {
        const actor = requireAuth(req, 'risks:certify');
        const body = await readJsonBody(req);
        const risk = store.mutate((st) => certifyRiskHazard(st, riskCertMatch[1], body, actor));
        await notifyChange('risk.certified', { riskId: risk.id, kid: risk.cert.kid }, risk.region);
        return sendJson(res, 200, risk);
      }

      // IEC 62304 Software Releases & SOUP
      if (method === 'GET' && pathname === '/api/software-releases') {
        const actor = requireAuth(req, 'software:read');
        const deviceId = parsedUrl.searchParams.get('deviceId');
        const releases = (store.getState().softwareReleases || []).filter(
          (r) => canAccessRegion(actor, r.region) && (!deviceId || r.deviceId === deviceId)
        );
        return sendJson(res, 200, { softwareReleases: releases });
      }

      if (method === 'POST' && pathname === '/api/software-releases') {
        const actor = requireAuth(req, 'software:write');
        const body = await readJsonBody(req);
        const rel = store.mutate((st) => createSoftwareRelease(st, body, actor));
        await notifyChange('software.created', { releaseId: rel.id, deviceId: rel.deviceId }, rel.region);
        return sendJson(res, 201, rel);
      }

      const soupPatchMatch = pathname.match(/^\/api\/software-releases\/([^/]+)\/soup$/);
      if (method === 'PATCH' && soupPatchMatch) {
        const actor = requireAuth(req, 'software:write');
        const body = await readJsonBody(req);
        const rel = store.mutate((st) => updateSoftwareSoup(st, soupPatchMatch[1], body, actor));
        await notifyChange('soup.updated', { releaseId: rel.id }, rel.region);
        return sendJson(res, 200, rel);
      }

      const swCertMatch = pathname.match(/^\/api\/software-releases\/([^/]+)\/certify$/);
      if (method === 'POST' && swCertMatch) {
        const actor = requireAuth(req, 'software:certify');
        const body = await readJsonBody(req);
        const rel = store.mutate((st) => certifySoftwareRelease(st, swCertMatch[1], body, actor));
        await notifyChange('software.certified', { releaseId: rel.id, kid: rel.cert.kid }, rel.region);
        return sendJson(res, 200, rel);
      }

      // EU MDR Art. 87 / FDA 21 CFR 803 Vigilance
      if (method === 'GET' && pathname === '/api/vigilance') {
        const actor = requireAuth(req, 'vigilance:read');
        const deviceId = parsedUrl.searchParams.get('deviceId');
        const reports = (store.getState().vigilanceReports || []).filter(
          (v) => canAccessRegion(actor, v.region) && (!deviceId || v.deviceId === deviceId)
        );
        return sendJson(res, 200, { vigilanceReports: reports });
      }

      if (method === 'POST' && pathname === '/api/vigilance') {
        const actor = requireAuth(req, 'vigilance:write');
        const body = await readJsonBody(req);
        const report = store.mutate((st) => createVigilanceReport(st, body, actor));
        await notifyChange('vigilance.created', { vigilanceId: report.id, deviceId: report.deviceId }, report.region);
        return sendJson(res, 201, report);
      }

      const vigPatchMatch = pathname.match(/^\/api\/vigilance\/([^/]+)$/);
      if (method === 'PATCH' && vigPatchMatch) {
        const actor = requireAuth(req, 'vigilance:write');
        const body = await readJsonBody(req);
        const report = store.mutate((st) => updateVigilanceReport(st, vigPatchMatch[1], body, actor));
        return sendJson(res, 200, report);
      }

      const vigCloseMatch = pathname.match(/^\/api\/vigilance\/([^/]+)\/close$/);
      if (method === 'POST' && vigCloseMatch) {
        const actor = requireAuth(req, 'vigilance:close');
        const body = await readJsonBody(req);
        const report = store.mutate((st) => closeVigilanceReport(st, vigCloseMatch[1], body, actor));
        await notifyChange('vigilance.closed', { vigilanceId: report.id, kid: report.cert.kid }, report.region);
        return sendJson(res, 200, report);
      }

      // PSUR & Clinical Evaluation (CER)
      if (method === 'GET' && pathname === '/api/psurs') {
        const actor = requireAuth(req, 'psur:read');
        const psurs = (store.getState().psurs || []).filter((p) => canAccessRegion(actor, p.region));
        return sendJson(res, 200, { psurs });
      }

      if (method === 'POST' && pathname === '/api/psurs') {
        const actor = requireAuth(req, 'psur:write');
        const body = await readJsonBody(req);
        const psur = store.mutate((st) => createPsur(st, body, actor));
        return sendJson(res, 201, psur);
      }

      const psurCertMatch = pathname.match(/^\/api\/psurs\/([^/]+)\/certify$/);
      if (method === 'POST' && psurCertMatch) {
        const actor = requireAuth(req, 'psur:certify');
        const body = await readJsonBody(req);
        const psur = store.mutate((st) => certifyPsur(st, psurCertMatch[1], body, actor));
        return sendJson(res, 200, psur);
      }

      if (method === 'GET' && pathname === '/api/clinical') {
        const actor = requireAuth(req, 'clinical:read');
        const clinicalEvaluations = (store.getState().clinicalEvaluations || []).filter((c) =>
          canAccessRegion(actor, c.region)
        );
        return sendJson(res, 200, { clinicalEvaluations });
      }

      if (method === 'POST' && pathname === '/api/clinical') {
        const actor = requireAuth(req, 'clinical:write');
        const body = await readJsonBody(req);
        const cer = store.mutate((st) => createClinicalEvaluation(st, body, actor));
        return sendJson(res, 201, cer);
      }

      const cerCertMatch = pathname.match(/^\/api\/clinical\/([^/]+)\/certify$/);
      if (method === 'POST' && cerCertMatch) {
        const actor = requireAuth(req, 'clinical:certify');
        const body = await readJsonBody(req);
        const cer = store.mutate((st) => certifyClinicalEvaluation(st, cerCertMatch[1], body, actor));
        return sendJson(res, 200, cer);
      }

      // Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:read');
        const waivers = (store.getState().waivers || []).filter((w) => canAccessRegion(actor, w.region));
        return sendJson(res, 200, { waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:write');
        const body = await readJsonBody(req);
        const waiver = store.mutate((st) => createWaiverRequest(st, body, actor));
        return sendJson(res, 201, waiver);
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        const actor = requireAuth(req, 'waivers:approve');
        const body = await readJsonBody(req);
        const waiver = store.mutate((st) => approveWaiver(st, waiverApproveMatch[1], body, actor));
        return sendJson(res, 200, waiver);
      }

      const waiverRevokeMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && waiverRevokeMatch) {
        const actor = requireAuth(req, 'waivers:approve');
        const waiver = store.mutate((st) => revokeWaiver(st, waiverRevokeMatch[1], actor));
        return sendJson(res, 200, waiver);
      }

      // Governance: Inspection Freeze, Posture Radar, Key Rotation
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, 'governance:freeze');
        const body = await readJsonBody(req);
        const freeze = store.mutate((st) => setInspectionFreeze(st, body, actor));
        await notifyChange('governance.freeze', freeze, 'ALL');
        return sendJson(res, 200, freeze);
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, 'radar:run');
        const snapshot = store.mutate((st) => runPostureRadar(st, actor));
        await notifyChange('radar.completed', { radarId: snapshot.id, passed: snapshot.passedDevices }, 'ALL');
        return sendJson(res, 200, snapshot);
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, 'keys:rotate');
        const rotated = store.mutate((st) => {
          const next = rotateSigningKey(st, actor);
          appendAudit(st, {
            action: 'SIGNING_KEY_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'jwks',
            resourceId: next.kid,
            summary: `Rotated Ed25519 signing key to ${next.kid}`,
          });
          return next;
        });
        return sendJson(res, 200, { activeKid: rotated.kid, jwks: getJwksDocument(store.getState()) });
      }

      // 15-Year AES-256-GCM AAD Evidence Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:read');
        const records = ((store.getState().vault && store.getState().vault.records) || [])
          .filter((r) => canAccessRegion(actor, r.region))
          .map((r) => sanitizeVaultMeta(r));
        return sendJson(res, 200, {
          activeKekId: store.getState().vault ? store.getState().vault.activeKekId : null,
          records,
        });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:write');
        const body = await readJsonBody(req);
        const meta = store.mutate((st) => storeDeviceEvidence(st, body, actor));
        return sendJson(res, 201, meta);
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, 'vault:rotate');
        const result = store.mutate((st) => {
          const resRot = rotateVaultKek(st, actor);
          appendAudit(st, {
            action: 'VAULT_KEK_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'vault',
            resourceId: resRot.newKekId,
            summary: `Rotated vault KEK ${resRot.oldKekId} -> ${resRot.newKekId} (${resRot.rewrapped} docs)`,
          });
          return resRot;
        });
        return sendJson(res, 200, result);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'GET' && vaultDecryptMatch) {
        const actor = requireAuth(req, 'vault:decrypt');
        const rec = ((store.getState().vault && store.getState().vault.records) || []).find(
          (r) => r.id === vaultDecryptMatch[1]
        );
        if (rec && !canAccessRegion(actor, rec.region)) {
          throw createError(403, 'REGION_SCOPE_FORBIDDEN', 'Vault record outside actor regionScope');
        }
        return sendJson(res, 200, decryptVaultDocument(store.getState(), vaultDecryptMatch[1]));
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, 'vault:hold');
        const body = await readJsonBody(req);
        const meta = store.mutate((st) => setVaultLegalHold(st, vaultHoldMatch[1], body.legalHold, body.reason));
        return sendJson(res, 200, meta);
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, 'vault:shred');
        const body = await readJsonBody(req);
        const meta = store.mutate((st) =>
          shredVaultDocument(st, vaultShredMatch[1], {
            overrideExpiredCheck: Boolean(body.overrideExpiredCheck),
          })
        );
        return sendJson(res, 200, meta);
      }

      // External Portal Admin & External Reviewer Routes
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requireAuth(req, 'portal:admin');
        const invites = (store.getState().portalInvites || []).map((i) => {
          const copy = { ...i };
          delete copy.pinHash;
          return copy;
        });
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        const invite = store.mutate((st) => createPortalInvite(st, body, actor));
        return sendJson(res, 201, invite);
      }

      const portalRevokeMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && portalRevokeMatch) {
        const actor = requireAuth(req, 'portal:admin');
        const invite = store.mutate((st) => revokePortalInvite(st, portalRevokeMatch[1], actor));
        return sendJson(res, 200, invite);
      }

      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const session = store.mutate((st) => loginPortalInvite(st, body.inviteId, body.pin));
        return sendJson(res, 200, session);
      }

      if (method === 'GET' && pathname === '/api/portal/view') {
        const portalCtx = requirePortalAuth(req);
        const requestedDeviceId = parsedUrl.searchParams.get('deviceId');
        return sendJson(res, 200, getPortalDeviceView(store.getState(), portalCtx, requestedDeviceId));
      }

      if (method === 'POST' && pathname === '/api/portal/observations') {
        const portalCtx = requirePortalAuth(req);
        const body = await readJsonBody(req);
        const obs = store.mutate((st) => submitPortalObservation(st, portalCtx, body));
        return sendJson(res, 201, obs);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, 'webhooks:read');
        const state = store.getState();
        return sendJson(res, 200, {
          webhooks: state.webhooks || [],
          deliveries: state.webhookDeliveries || [],
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, 'webhooks:write');
        const body = await readJsonBody(req);
        const hook = store.mutate((st) => createWebhook(st, body, { allowLoopback: allowLoopbackWebhooks }));
        appendAudit(store.getState(), {
          action: 'WEBHOOK_CREATED',
          actorId: actor.id,
          actorRole: actor.role,
          regionScope: 'ALL',
          resourceType: 'webhook',
          resourceId: hook.id,
          summary: `Registered webhook ${hook.name}`,
        });
        store.save();
        return sendJson(res, 201, hook);
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        requireAuth(req, 'webhooks:write');
        const hook = store.mutate((st) => rotateWebhookSecret(st, whRotateMatch[1]));
        return sendJson(res, 200, hook);
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requireAuth(req, 'webhooks:write');
        const delivery = await replayDelivery(store.getState(), whReplayMatch[1], {
          allowLoopback: allowLoopbackWebhooks,
        });
        store.save();
        return sendJson(res, 200, delivery);
      }

      // CSV Exports
      if (method === 'GET' && pathname === '/api/exports/devices.csv') {
        const actor = requireAuth(req, 'exports:read');
        const csv = exportDevicesCsv(store.getState(), actor);
        res.setHeader('Content-Disposition', 'attachment; filename="mdrforge-devices.csv"');
        return sendText(res, 200, 'text/csv; charset=utf-8', csv);
      }

      if (method === 'GET' && pathname === '/api/exports/risks.csv') {
        const actor = requireAuth(req, 'exports:read');
        const csv = exportRisksCsv(store.getState(), actor);
        res.setHeader('Content-Disposition', 'attachment; filename="mdrforge-iso14971-risks.csv"');
        return sendText(res, 200, 'text/csv; charset=utf-8', csv);
      }

      if (method === 'GET' && pathname === '/api/exports/vigilance.csv') {
        const actor = requireAuth(req, 'exports:read');
        const csv = exportVigilanceCsv(store.getState(), actor);
        res.setHeader('Content-Disposition', 'attachment; filename="mdrforge-vigilance.csv"');
        return sendText(res, 200, 'text/csv; charset=utf-8', csv);
      }

      // Audit Trail
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, 'audit:read');
        const state = store.getState();
        const chain = verifyAuditChain(state.auditLog);
        const entries = (state.auditLog || []).filter((e) => canAccessRegion(actor, e.regionScope));
        return sendJson(res, 200, { chain, entries: entries.slice(-100).reverse() });
      }

      return sendJson(res, 404, { error: 'NOT_FOUND', message: `Route ${method} ${pathname} not found` });
    } catch (err) {
      const status = err && err.status ? err.status : 500;
      return sendJson(res, status, {
        error: err && err.code ? err.code : 'INTERNAL_ERROR',
        message: err && err.message ? err.message : 'Unexpected server error',
        details: err && err.details ? err.details : undefined,
      });
    }
  });

  server.mdrStore = store;
  server.mdrSseHub = sseHub;
  server.shutdown = () =>
    new Promise((resolve) => {
      sseHub.closeAll();
      if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
      server.close(() => resolve());
    });

  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3106);
  const host = process.env.HOST || '127.0.0.1';
  const srv = createMdrForgeServer({
    dataFile: process.env.MDRFORGE_DATA_FILE,
    allowLoopbackWebhooks: process.env.MDRFORGE_ALLOW_LOOPBACK === '1',
  });
  srv.listen(port, host, () => {
    console.log(`MDRForge listening on http://${host}:${port}`);
  });
}

module.exports = { createMdrForgeServer, CSP_HEADER };
