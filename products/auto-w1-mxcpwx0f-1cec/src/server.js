'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { StateStore } = require('./store');
const { SseHub } = require('./sse-hub');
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
  verifyPortalToken,
  createPortalToken,
} = require('./security');
const {
  validateEuEedFacilityId,
  validatePeeringDbFacilityId,
  validateBacnetDeviceInstance,
  validateZoneControllerId,
  validateTierAndEn50600,
  classifyNis2AndEedScope,
  computeEedSustainabilityMetrics,
  evaluateOtSubsystemGate,
  evaluateFirmwareChangeGate,
  computeIncidentExposure,
  formatEurCents,
} = require('./dcsec-engine');
const {
  NON_WAIVABLE_CONTROLS,
  createDefaultControls,
  computeFacilityReadiness,
  runAuditRegressionGate,
  runRadarSweep,
  issueTypedCertificate,
} = require('./compliance-engine');
const {
  sanitizeVaultMeta,
  storeVaultDocument,
  decryptVaultDocument,
  rotateVaultKek,
  setVaultLegalHold,
  shredVaultDocument,
} = require('./vault-engine');
const {
  sanitizeWebhook,
  createWebhook,
  rotateWebhookSecret,
  emitWebhookEvent,
  replayDelivery,
} = require('./webhook-engine');
const { buildA4DossierHtml, buildControlsCsv, buildEedCsv } = require('./exporters');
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
      message: (err && err.message) || 'Unexpected error',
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
        const parseErr = new Error('Invalid JSON request body');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

function sanitizeFacilityForPortal(fac, state) {
  const readiness = computeFacilityReadiness(state, fac.id);
  const subsystems = (state.subsystems || [])
    .filter((s) => s.facilityId === fac.id)
    .map((s) => ({
      id: s.id,
      controllerId: s.controllerId,
      name: s.name,
      subsystemType: s.subsystemType,
      protocol: s.protocol,
      iec62443Zone: s.iec62443Zone,
      gateDecision: s.lastEvaluation ? s.lastEvaluation.gateDecision : 'PENDING',
      securityLevelAchieved: s.lastEvaluation ? s.lastEvaluation.securityLevelAchieved : 'SL-0',
      // Explicitly omit internalIp and internalManagementCidr for Zero-Leakage Guarantee
    }));

  const certs = (state.certificates || [])
    .filter((c) => c.payload && c.payload.facilityId === fac.id)
    .slice(0, 12)
    .map((c) => ({
      id: c.id,
      certType: c.certType,
      kid: c.kid,
      issuedAt: c.issuedAt,
      digestSha256: c.digestSha256,
      token: c.token,
    }));

  return {
    id: fac.id,
    name: fac.name,
    operatorName: fac.operatorName,
    countryCode: fac.countryCode,
    city: fac.city,
    eedFacilityId: fac.eedFacilityId,
    peeringDbId: fac.peeringDbId,
    tier: fac.tier,
    en50600Class: fac.en50600Class,
    installedItPowerKw: fac.installedItPowerKw,
    coolingArchitecture: fac.coolingArchitecture,
    status: fac.status,
    readiness: {
      score: readiness.score,
      grade: readiness.grade,
      readyForCertification: readiness.readyForCertification,
      nis2EntityType: readiness.scope.nis2EntityType,
      eedReportingMandatory: readiness.scope.eedReportingMandatory,
      controlsSummary: readiness.controlsSummary,
      subsystemsSummary: readiness.subsystemsSummary,
      eedSummary: readiness.eedSummary,
    },
    subsystems,
    certificates: certs,
  };
}

function serveStaticFile(res, filePath, isWidget = false) {
  const resolved = path.resolve(filePath);
  if (!resolved.startsWith(path.resolve(PUBLIC_DIR))) {
    sendJson(res, 403, { error: { code: 'FORBIDDEN_PATH', message: 'Access denied' } });
    return;
  }
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
    sendJson(res, 404, { error: { code: 'NOT_FOUND', message: 'Static asset not found' } });
    return;
  }
  const ext = path.extname(resolved).toLowerCase();
  const contentType = MIME_TYPES[ext] || 'application/octet-stream';
  const body = fs.readFileSync(resolved);
  const headers = {
    'Content-Type': contentType,
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-cache',
  };
  if (ext === '.html') {
    headers['X-Frame-Options'] = 'DENY';
    headers['Content-Security-Policy'] =
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'";
  }
  if (isWidget) {
    headers['Access-Control-Allow-Origin'] = '*';
  }
  res.writeHead(200, headers);
  res.end(body);
}

function createServer(options = {}) {
  const store = new StateStore(options.stateFile);
  const state = store.load();
  const sse = new SseHub();
  const webhookOptions = { allowLoopback: Boolean(options.allowLoopbackWebhooks) };

  const persist = () => store.save();

  const notify = async (eventName, payload) => {
    sse.broadcast(eventName, payload);
    try {
      await emitWebhookEvent(state, eventName, payload, webhookOptions);
    } catch {
      // Delivery status is recorded inside state.webhookDeliveries
    }
  };

  const server = http.createServer(async (req, res) => {
    try {
      const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
      const pathname = reqUrl.pathname;
      const method = (req.method || 'GET').toUpperCase();

      // Static UI, Portal & Embeddable Widget
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'index.html'));
      }
      if (method === 'GET' && pathname === '/portal') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'portal.html'));
      }
      if (method === 'GET' && pathname === '/widget.js') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'widget.js'), true);
      }
      if (method === 'GET' && pathname.startsWith('/assets/')) {
        const assetName = path.basename(pathname.slice('/assets/'.length));
        return serveStaticFile(res, path.join(PUBLIC_DIR, assetName));
      }

      // Public / Unauthenticated Discovery & Verification Endpoints
      if (method === 'GET' && pathname === '/api/health') {
        const activeKey = ensureSigningKeys(state);
        const chain = verifyAuditChain(state.auditLog);
        return sendJson(res, 200, {
          status: 'ok',
          product: 'DCSecForge',
          version: '1.0.0',
          nodeVersion: process.version,
          activeSigningKid: activeKey.kid,
          auditChainValid: chain.valid,
          auditEntries: chain.count,
          facilitiesCount: (state.facilities || []).length,
          emergencyChangeFreeze: Boolean(state.governance && state.governance.emergencyChangeFreeze.active),
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwksDocument(state), { 'Access-Control-Allow-Origin': '*' });
      }

      if (method === 'GET' && pathname === '/api/openapi.json') {
        return sendJson(res, 200, buildOpenApiSpec(req.headers.host, 'http'));
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const result = verifyCertificateToken(body.token, state);
        return sendJson(res, 200, result, { 'Access-Control-Allow-Origin': '*' });
      }

      // Zero-Leakage Tenant / Regulator Portal API
      const portalMatch = /^\/api\/portal\/([^/]+)\/summary$/.exec(pathname);
      if (method === 'GET' && portalMatch) {
        const rawToken = decodeURIComponent(portalMatch[1]);
        const pt = verifyPortalToken(state, rawToken);
        if (!pt) {
          return sendJson(res, 401, { error: { code: 'INVALID_PORTAL_TOKEN', message: 'Invalid or expired portal token' } });
        }
        const targetFacilities = pt.facilityId
          ? (state.facilities || []).filter((f) => f.id === pt.facilityId)
          : state.facilities || [];
        return sendJson(
          res,
          200,
          {
            portal: {
              id: pt.id,
              label: pt.label,
              audience: pt.audience,
              expiresAt: pt.expiresAt,
            },
            zeroLeakageRedacted: true,
            jwks: getJwksDocument(state),
            facilities: targetFacilities.map((f) => sanitizeFacilityForPortal(f, state)),
            generatedAt: new Date().toISOString(),
          },
          { 'Access-Control-Allow-Origin': '*' }
        );
      }

      // Authenticated API Routes
      const actor = authenticateRequest(req, state);

      // SSE Stream
      if (method === 'GET' && pathname === '/api/events/stream') {
        requirePermission(actor, 'overview:read');
        sse.addClient(res, { actorId: actor.id, role: actor.role });
        return;
      }

      // Overview
      if (method === 'GET' && pathname === '/api/overview') {
        requirePermission(actor, 'overview:read');
        const readinessList = (state.facilities || []).map((f) => computeFacilityReadiness(state, f.id));
        let totalExposure = 0n;
        let totalItKw = 0;
        let blockedSubsystems = 0;
        for (const r of readinessList) {
          totalExposure += BigInt(r.aggregateExposureEurCents || '0');
          totalItKw += r.scope.installedItPowerKw;
          blockedSubsystems += r.subsystemsSummary.blocked;
        }
        const avgScore =
          readinessList.length > 0
            ? Math.round(readinessList.reduce((acc, r) => acc + r.score, 0) / readinessList.length)
            : 100;
        return sendJson(res, 200, {
          product: 'DCSecForge',
          version: '1.0.0',
          actor: { id: actor.id, name: actor.name, role: actor.role },
          governance: state.governance,
          summary: {
            facilitiesCount: readinessList.length,
            totalInstalledItPowerKw: totalItKw,
            averageReadinessScore: avgScore,
            subsystemsCount: (state.subsystems || []).length,
            blockedSubsystems,
            openIncidents: (state.incidents || []).filter((i) => i.status !== 'CLOSED').length,
            vaultRecordsCount: (state.vault && state.vault.records ? state.vault.records.length : 0),
            certificatesCount: (state.certificates || []).length,
            aggregateExposureEurCents: totalExposure.toString(),
            aggregateExposureFormatted: formatEurCents(totalExposure),
          },
          auditChain: verifyAuditChain(state.auditLog),
          facilities: readinessList,
        });
      }

      // Facilities CRUD & Certification
      if (method === 'GET' && pathname === '/api/facilities') {
        requirePermission(actor, 'facilities:read');
        const items = (state.facilities || []).map((f) => ({
          ...f,
          readiness: computeFacilityReadiness(state, f.id),
        }));
        return sendJson(res, 200, { facilities: items });
      }

      if (method === 'POST' && pathname === '/api/facilities') {
        requirePermission(actor, 'facilities:write');
        const body = await readJsonBody(req);
        const eedCheck = validateEuEedFacilityId(body.eedFacilityId);
        if (!eedCheck.valid) {
          const err = new Error(eedCheck.reason);
          err.status = 400;
          err.code = 'INVALID_EED_FACILITY_ID';
          throw err;
        }
        const pdbCheck = validatePeeringDbFacilityId(body.peeringDbId);
        if (!pdbCheck.valid) {
          const err = new Error(pdbCheck.reason);
          err.status = 400;
          err.code = 'INVALID_PEERINGDB_ID';
          throw err;
        }
        const tierCheck = validateTierAndEn50600(body.tier, body.en50600Class);
        if (!tierCheck.valid) {
          const err = new Error(tierCheck.errors.join('; '));
          err.status = 400;
          err.code = 'INVALID_TIER_CLASS';
          throw err;
        }
        const fac = {
          id: randomId('fac'),
          name: String(body.name || 'Unnamed Data Center Campus').trim(),
          operatorName: String(body.operatorName || 'Operator Entity').trim(),
          countryCode: eedCheck.countryCode,
          city: String(body.city || 'Frankfurt').trim(),
          campusZone: String(body.campusZone || `EU_${eedCheck.countryCode}_CAMPUS`).toUpperCase(),
          eedFacilityId: eedCheck.normalized,
          peeringDbId: pdbCheck.normalized,
          tier: tierCheck.tier,
          en50600Class: tierCheck.en50600Class,
          installedItPowerKw: Math.max(0, Math.floor(Number(body.installedItPowerKw || 0))),
          maxRackDensityKw: Math.max(1, Number(body.maxRackDensityKw || 15)),
          commissioningYear: Number(body.commissioningYear || 2026),
          staffCount: Math.max(1, Math.floor(Number(body.staffCount || 50))),
          annualTurnoverEurCents: String(BigInt(body.annualTurnoverEurCents || '5000000000')),
          contractedMrrEurCents: String(BigInt(body.contractedMrrEurCents || '150000000')),
          isCloudOrIxSystemic: Boolean(body.isCloudOrIxSystemic),
          coolingArchitecture: String(body.coolingArchitecture || 'DIRECT_TO_CHIP_LIQUID_CDU_HYBRID').toUpperCase(),
          internalManagementCidr: String(body.internalManagementCidr || '10.242.0.0/20'),
          status: 'ACTIVE',
          createdAt: new Date().toISOString(),
        };
        state.facilities.unshift(fac);
        state.controls.push(...createDefaultControls(fac.id));
        const scope = classifyNis2AndEedScope(fac);
        const cert = issueTypedCertificate(state, 'DCSC1', {
          facilityId: fac.id,
          facilityName: fac.name,
          eedFacilityId: fac.eedFacilityId,
          peeringDbId: fac.peeringDbId,
          tier: fac.tier,
          en50600Class: fac.en50600Class,
          nis2EntityType: scope.nis2EntityType,
        });
        appendAuditEvent(state, 'FACILITY_REGISTERED', actor, { facilityId: fac.id, eedFacilityId: fac.eedFacilityId });
        persist();
        await notify('facility.registered', { facilityId: fac.id, name: fac.name, eedFacilityId: fac.eedFacilityId });
        return sendJson(res, 201, { facility: fac, scope, certificate: cert });
      }

      const facCertMatch = /^\/api\/facilities\/([^/]+)\/certify$/.exec(pathname);
      if (method === 'POST' && facCertMatch) {
        requirePermission(actor, 'facilities:certify');
        const facilityId = decodeURIComponent(facCertMatch[1]);
        const gate = runAuditRegressionGate(state, facilityId);
        if (!gate.passed) {
          return sendJson(res, 409, {
            error: {
              code: 'CERTIFICATION_REGRESSION_BLOCKED',
              message: gate.blockers.join('; '),
              blockers: gate.blockers,
            },
          });
        }
        const fac = state.facilities.find((f) => f.id === facilityId);
        fac.status = 'CERTIFIED';
        const cert = issueTypedCertificate(state, 'DCPA1', {
          facilityId: fac.id,
          facilityName: fac.name,
          eedFacilityId: fac.eedFacilityId,
          score: gate.readiness.score,
          grade: gate.readiness.grade,
          nis2EntityType: gate.readiness.scope.nis2EntityType,
        });
        appendAuditEvent(state, 'FACILITY_CERTIFIED', actor, { facilityId: fac.id, score: gate.readiness.score, certId: cert.id });
        persist();
        await notify('facility.certified', { facilityId: fac.id, certId: cert.id, score: gate.readiness.score });
        return sendJson(res, 200, { facility: fac, readiness: gate.readiness, certificate: cert });
      }

      // EU EED 2024/1364 Sustainability Reports
      if (method === 'GET' && pathname === '/api/eed') {
        requirePermission(actor, 'eed:read');
        const facilityId = reqUrl.searchParams.get('facilityId');
        const reports = (state.eedReports || []).filter((e) => !facilityId || e.facilityId === facilityId);
        return sendJson(res, 200, { eedReports: reports });
      }

      if (method === 'POST' && pathname === '/api/eed') {
        requirePermission(actor, 'eed:write');
        const body = await readJsonBody(req);
        const fac = (state.facilities || []).find((f) => f.id === body.facilityId);
        if (!fac) {
          const err = new Error(`Facility "${body.facilityId}" not found`);
          err.status = 404;
          err.code = 'FACILITY_NOT_FOUND';
          throw err;
        }
        const metrics = computeEedSustainabilityMetrics(body, fac);
        const record = {
          id: randomId('eed'),
          facilityId: fac.id,
          reportingPeriod: metrics.reportingPeriod,
          installedItPowerKw: metrics.installedItPowerKw,
          totalFacilityEnergyKwh: Number(body.totalFacilityEnergyKwh),
          itEquipmentEnergyKwh: Number(body.itEquipmentEnergyKwh),
          waterConsumptionLiters: Number(body.waterConsumptionLiters || 0),
          renewableEnergyKwh: Number(body.renewableEnergyKwh || 0),
          reusedWasteHeatKwh: Number(body.reusedWasteHeatKwh || 0),
          metrics,
          createdBy: actor.id,
          createdAt: new Date().toISOString(),
        };
        state.eedReports.unshift(record);
        const cert = issueTypedCertificate(state, 'DCEE1', {
          facilityId: fac.id,
          eedFacilityId: fac.eedFacilityId,
          reportingPeriod: metrics.reportingPeriod,
          pueFormatted: metrics.pueFormatted,
          wueLitersPerKwhFormatted: metrics.wueLitersPerKwhFormatted,
          refPercentFormatted: metrics.refPercentFormatted,
          erfPercentFormatted: metrics.erfPercentFormatted,
          eedStatus: metrics.eedStatus,
        });
        appendAuditEvent(state, 'EED_REPORT_RECORDED', actor, { facilityId: fac.id, pue: metrics.pueFormatted, eedStatus: metrics.eedStatus });
        persist();
        await notify('eed.recorded', { facilityId: fac.id, pue: metrics.pueFormatted, eedStatus: metrics.eedStatus });
        return sendJson(res, 201, { eedReport: record, certificate: cert });
      }

      // BMS / EPMS / Liquid-Cooling CDU / EPO OT Subsystems & Air-Gap Gate
      if (method === 'GET' && pathname === '/api/subsystems') {
        requirePermission(actor, 'subsystems:read');
        const facilityId = reqUrl.searchParams.get('facilityId');
        const items = (state.subsystems || []).filter((s) => !facilityId || s.facilityId === facilityId);
        return sendJson(res, 200, { subsystems: items });
      }

      if (method === 'POST' && pathname === '/api/subsystems') {
        requirePermission(actor, 'subsystems:write');
        const body = await readJsonBody(req);
        const fac = (state.facilities || []).find((f) => f.id === body.facilityId);
        if (!fac) {
          const err = new Error(`Facility "${body.facilityId}" not found`);
          err.status = 404;
          err.code = 'FACILITY_NOT_FOUND';
          throw err;
        }
        const ctrlCheck = validateZoneControllerId(body.controllerId);
        if (!ctrlCheck.valid) {
          const err = new Error(ctrlCheck.reason);
          err.status = 400;
          err.code = 'INVALID_CONTROLLER_ID';
          throw err;
        }
        if (body.bacnetDeviceInstance != null) {
          const bCheck = validateBacnetDeviceInstance(body.bacnetDeviceInstance);
          if (!bCheck.valid) {
            const err = new Error(bCheck.reason);
            err.status = 400;
            err.code = 'INVALID_BACNET_INSTANCE';
            throw err;
          }
        }
        const node = {
          id: randomId('sub'),
          facilityId: fac.id,
          controllerId: ctrlCheck.normalized,
          name: String(body.name || ctrlCheck.normalized).trim(),
          subsystemType: String(body.subsystemType || 'BMS_CHILLER').toUpperCase(),
          vendor: String(body.vendor || 'MEP Vendor').trim(),
          protocol: String(body.protocol || 'BACNET_SC_TLS13').toUpperCase(),
          bacnetDeviceInstance: body.bacnetDeviceInstance != null ? Number(body.bacnetDeviceInstance) : null,
          iec62443Zone: String(body.iec62443Zone || 'ZONE_1_OT_CRITICAL').toUpperCase(),
          internalIp: String(body.internalIp || '10.240.99.10'),
          routableFromCorpIt: Boolean(body.routableFromCorpIt),
          routableFromTenantNetwork: Boolean(body.routableFromTenantNetwork),
          iec62443DmzProxyEnforced: Boolean(body.iec62443DmzProxyEnforced),
          remoteIpActuationEnabled: Boolean(body.remoteIpActuationEnabled),
          physicalKeySwitchAirGap: Boolean(body.physicalKeySwitchAirGap),
          hardwareThermalWatchdog: Boolean(body.hardwareThermalWatchdog),
          vendorCellularModemActive: Boolean(body.vendorCellularModemActive),
          vendorRemoteAccessEnabled: Boolean(body.vendorRemoteAccessEnabled),
          dualControlJitEnforced: Boolean(body.dualControlJitEnforced),
          tenantVrfIsolated: Boolean(body.tenantVrfIsolated),
          sharedIpmiBmcBackbone: Boolean(body.sharedIpmiBmcBackbone),
          defaultCredentialsPresent: Boolean(body.defaultCredentialsPresent),
          unpatchedKevAgeDays: Number(body.unpatchedKevAgeDays || 0),
          compensatingVirtualPatchOrAirGap: Boolean(body.compensatingVirtualPatchOrAirGap),
          createdBy: actor.id,
          createdAt: new Date().toISOString(),
        };
        node.lastEvaluation = evaluateOtSubsystemGate(node, fac);
        state.subsystems.unshift(node);
        appendAuditEvent(state, 'OT_SUBSYSTEM_EVALUATED', actor, {
          subsystemId: node.id,
          controllerId: node.controllerId,
          gateDecision: node.lastEvaluation.gateDecision,
          hardBlockCount: node.lastEvaluation.hardBlockCount,
        });
        persist();
        await notify('subsystem.evaluated', {
          subsystemId: node.id,
          controllerId: node.controllerId,
          gateDecision: node.lastEvaluation.gateDecision,
        });
        return sendJson(res, 201, { subsystem: node, evaluation: node.lastEvaluation });
      }

      const subCertMatch = /^\/api\/subsystems\/([^/]+)\/certify$/.exec(pathname);
      if (method === 'POST' && subCertMatch) {
        requirePermission(actor, 'subsystems:approve');
        const subId = decodeURIComponent(subCertMatch[1]);
        const node = (state.subsystems || []).find((s) => s.id === subId);
        if (!node) {
          const err = new Error(`Subsystem "${subId}" not found`);
          err.status = 404;
          err.code = 'SUBSYSTEM_NOT_FOUND';
          throw err;
        }
        const fac = (state.facilities || []).find((f) => f.id === node.facilityId) || {};
        const evaluation = evaluateOtSubsystemGate(node, fac);
        node.lastEvaluation = evaluation;
        if (evaluation.gateDecision !== 'PASS') {
          return sendJson(res, 409, {
            error: {
              code: 'OT_AIRGAP_GATE_BLOCKED',
              message: `Cannot certify subsystem "${node.controllerId}" — ${evaluation.hardBlockCount} hard block(s) active`,
              hardBlocks: evaluation.hardBlocks,
            },
          });
        }
        const cert = issueTypedCertificate(state, 'DCOT1', {
          facilityId: node.facilityId,
          subsystemId: node.id,
          controllerId: node.controllerId,
          subsystemType: node.subsystemType,
          protocol: node.protocol,
          securityLevelAchieved: evaluation.securityLevelAchieved,
        });
        appendAuditEvent(state, 'OT_SUBSYSTEM_CERTIFIED', actor, { subsystemId: node.id, certId: cert.id });
        persist();
        return sendJson(res, 200, { subsystem: node, evaluation, certificate: cert });
      }

      // Firmware Change-Window Gate & Emergency Freeze Kill-Switch
      if (method === 'POST' && pathname === '/api/governance/change-freeze') {
        requirePermission(actor, 'governance:freeze');
        const body = await readJsonBody(req);
        state.governance.emergencyChangeFreeze = {
          active: Boolean(body.active),
          reason: body.active ? String(body.reason || 'Emergency Peak Grid / Thermal Change Freeze').trim() : null,
          activatedBy: actor.id,
          activatedAt: new Date().toISOString(),
        };
        appendAuditEvent(state, 'EMERGENCY_CHANGE_FREEZE_TOGGLED', actor, state.governance.emergencyChangeFreeze);
        persist();
        await notify('governance.change_freeze', state.governance.emergencyChangeFreeze);
        return sendJson(res, 200, { emergencyChangeFreeze: state.governance.emergencyChangeFreeze });
      }

      if (method === 'GET' && pathname === '/api/firmware') {
        requirePermission(actor, 'firmware:read');
        return sendJson(res, 200, {
          emergencyChangeFreeze: state.governance.emergencyChangeFreeze,
          firmwareReleases: state.firmwareReleases || [],
        });
      }

      if (method === 'POST' && pathname === '/api/firmware') {
        requirePermission(actor, 'firmware:write');
        const body = await readJsonBody(req);
        const fac = (state.facilities || []).find((f) => f.id === body.facilityId);
        if (!fac) {
          const err = new Error(`Facility "${body.facilityId}" not found`);
          err.status = 404;
          err.code = 'FACILITY_NOT_FOUND';
          throw err;
        }
        const rel = {
          id: randomId('fw'),
          facilityId: fac.id,
          subsystemId: body.subsystemId || null,
          controllerModel: String(body.controllerModel || 'BMS/CDU Controller').trim(),
          firmwareVersion: String(body.firmwareVersion || '1.0.0').trim(),
          signatureAlg: String(body.signatureAlg || '').toUpperCase(),
          sha256Digest: String(body.sha256Digest || '').trim(),
          sbomAttested: Boolean(body.sbomAttested),
          sbomFormat: String(body.sbomFormat || '').toUpperCase(),
          labThermalSoakPassed: Boolean(body.labThermalSoakPassed),
          targetPowerFeed: String(body.targetPowerFeed || 'FEED_A').toUpperCase(),
          nPlusOneRedundancyVerified: Boolean(body.nPlusOneRedundancyVerified),
          canaryBlastRadiusPercent: Number(body.canaryBlastRadiusPercent ?? 100),
          ambientTempC: Number(body.ambientTempC ?? 25),
          coolingHeadroomPercent: Number(body.coolingHeadroomPercent ?? 25),
          status: 'PENDING',
          createdBy: actor.id,
          createdAt: new Date().toISOString(),
        };
        const evaluation = evaluateFirmwareChangeGate(rel, fac, state);
        rel.lastEvaluation = evaluation;
        rel.status = evaluation.gateDecision === 'APPROVED_FOR_CANARY' ? 'READY_FOR_APPROVAL' : 'BLOCKED';
        state.firmwareReleases.unshift(rel);
        appendAuditEvent(state, 'FIRMWARE_RELEASE_EVALUATED', actor, {
          firmwareId: rel.id,
          gateDecision: evaluation.gateDecision,
          hardBlockCount: evaluation.hardBlockCount,
        });
        persist();
        return sendJson(res, 201, { firmwareRelease: rel, evaluation });
      }

      const fwApproveMatch = /^\/api\/firmware\/([^/]+)\/approve$/.exec(pathname);
      if (method === 'POST' && fwApproveMatch) {
        requirePermission(actor, 'firmware:approve');
        const fwId = decodeURIComponent(fwApproveMatch[1]);
        const rel = (state.firmwareReleases || []).find((r) => r.id === fwId);
        if (!rel) {
          const err = new Error(`Firmware release "${fwId}" not found`);
          err.status = 404;
          err.code = 'FIRMWARE_NOT_FOUND';
          throw err;
        }
        const fac = (state.facilities || []).find((f) => f.id === rel.facilityId) || {};
        const evaluation = evaluateFirmwareChangeGate(rel, fac, state);
        rel.lastEvaluation = evaluation;
        if (evaluation.gateDecision !== 'APPROVED_FOR_CANARY') {
          rel.status = 'BLOCKED';
          persist();
          return sendJson(res, 409, {
            error: {
              code: 'FIRMWARE_GATE_BLOCKED',
              message: `Firmware release "${rel.firmwareVersion}" blocked by ${evaluation.hardBlockCount} gate invariant(s)`,
              hardBlocks: evaluation.hardBlocks,
            },
          });
        }
        rel.status = 'APPROVED';
        rel.approvedBy = actor.id;
        rel.approvedAt = new Date().toISOString();
        const cert = issueTypedCertificate(state, 'DCFW1', {
          facilityId: rel.facilityId,
          firmwareId: rel.id,
          controllerModel: rel.controllerModel,
          firmwareVersion: rel.firmwareVersion,
          sha256Digest: rel.sha256Digest,
          targetPowerFeed: rel.targetPowerFeed,
          canaryBlastRadiusPercent: rel.canaryBlastRadiusPercent,
        });
        appendAuditEvent(state, 'FIRMWARE_RELEASE_APPROVED', actor, { firmwareId: rel.id, certId: cert.id });
        persist();
        await notify('firmware.approved', { firmwareId: rel.id, certId: cert.id });
        return sendJson(res, 200, { firmwareRelease: rel, evaluation, certificate: cert });
      }

      // 18 Controls
      if (method === 'GET' && pathname === '/api/controls') {
        requirePermission(actor, 'controls:read');
        const facilityId = reqUrl.searchParams.get('facilityId');
        const items = (state.controls || []).filter((c) => !facilityId || c.facilityId === facilityId);
        return sendJson(res, 200, { controls: items });
      }

      const ctrlMatch = /^\/api\/controls\/([^/]+)\/([^/]+)$/.exec(pathname);
      if (method === 'PATCH' && ctrlMatch) {
        requirePermission(actor, 'controls:write');
        const facilityId = decodeURIComponent(ctrlMatch[1]);
        const controlId = decodeURIComponent(ctrlMatch[2]).toUpperCase();
        const ctrl = (state.controls || []).find((c) => c.facilityId === facilityId && c.id === controlId);
        if (!ctrl) {
          const err = new Error(`Control "${controlId}" for facility "${facilityId}" not found`);
          err.status = 404;
          err.code = 'CONTROL_NOT_FOUND';
          throw err;
        }
        const body = await readJsonBody(req);
        const nextStatus = String(body.status || ctrl.status).toUpperCase();
        if (!['PASS', 'FAIL', 'WAIVED'].includes(nextStatus)) {
          const err = new Error('Control status must be PASS, FAIL, or WAIVED');
          err.status = 400;
          err.code = 'INVALID_CONTROL_STATUS';
          throw err;
        }
        if (nextStatus === 'WAIVED' && NON_WAIVABLE_CONTROLS.has(ctrl.id)) {
          const err = new Error(`Control "${ctrl.id}" is a non-waivable life-safety / segmentation invariant`);
          err.status = 409;
          err.code = 'NON_WAIVABLE_SAFETY_INVARIANT';
          throw err;
        }
        ctrl.status = nextStatus;
        if (body.evidenceRef != null) ctrl.evidenceRef = String(body.evidenceRef);
        if (body.notes != null) ctrl.notes = String(body.notes);
        if (body.owner != null) ctrl.owner = String(body.owner);
        ctrl.lastVerifiedAt = new Date().toISOString();
        appendAuditEvent(state, 'CONTROL_UPDATED', actor, { facilityId, controlId, status: nextStatus });
        persist();
        return sendJson(res, 200, { control: ctrl, readiness: computeFacilityReadiness(state, facilityId) });
      }

      // Audits with Regression Gate
      if (method === 'GET' && pathname === '/api/audits') {
        requirePermission(actor, 'audits:read');
        return sendJson(res, 200, { audits: state.audits || [] });
      }

      if (method === 'POST' && pathname === '/api/audits') {
        requirePermission(actor, 'audits:approve');
        const body = await readJsonBody(req);
        const gate = runAuditRegressionGate(state, body.facilityId);
        if (!gate.passed) {
          return sendJson(res, 409, {
            error: {
              code: 'AUDIT_REGRESSION_BLOCKED',
              message: `Audit sign-off blocked: ${gate.blockers.join('; ')}`,
              blockers: gate.blockers,
              readiness: gate.readiness,
            },
          });
        }
        const audit = {
          id: randomId('aud'),
          facilityId: body.facilityId,
          standard: String(body.standard || 'EN 50600 + IEC 62443-3-3 + EU NIS2 + EU EED 2024/1364'),
          auditorName: String(body.auditorName || actor.name),
          status: 'CERTIFIED',
          scoreAtApproval: gate.readiness.score,
          createdBy: actor.id,
          createdAt: new Date().toISOString(),
          approvedAt: new Date().toISOString(),
        };
        state.audits.unshift(audit);
        const cert = issueTypedCertificate(state, 'DCPA1', {
          facilityId: body.facilityId,
          auditId: audit.id,
          standard: audit.standard,
          scoreAtApproval: audit.scoreAtApproval,
        });
        appendAuditEvent(state, 'AUDIT_CERTIFIED', actor, { auditId: audit.id, facilityId: body.facilityId, score: audit.scoreAtApproval });
        persist();
        return sendJson(res, 201, { audit, readiness: gate.readiness, certificate: cert });
      }

      // Incidents & Statutory Clocks
      if (method === 'GET' && pathname === '/api/incidents') {
        requirePermission(actor, 'incidents:read');
        const enriched = (state.incidents || []).map((inc) => {
          const fac = (state.facilities || []).find((f) => f.id === inc.facilityId) || {};
          return { ...inc, analysis: computeIncidentExposure(inc, fac) };
        });
        return sendJson(res, 200, { incidents: enriched });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        requirePermission(actor, 'incidents:write');
        const body = await readJsonBody(req);
        const fac = (state.facilities || []).find((f) => f.id === body.facilityId);
        if (!fac) {
          const err = new Error(`Facility "${body.facilityId}" not found`);
          err.status = 404;
          err.code = 'FACILITY_NOT_FOUND';
          throw err;
        }
        const inc = {
          id: randomId('inc'),
          facilityId: fac.id,
          title: String(body.title || 'Data Center OT/Thermal Security Incident').trim(),
          category: String(body.category || 'CDU_COOLING_ANOMALY').toUpperCase(),
          severity: String(body.severity || 'CRITICAL').toUpperCase(),
          detectedAt: body.detectedAt || new Date().toISOString(),
          outageMinutes: Math.max(0, Math.floor(Number(body.outageMinutes || 0))),
          affectedItLoadKw: Math.max(0, Math.floor(Number(body.affectedItLoadKw || 0))),
          coolingLoss: Boolean(body.coolingLoss),
          eedTelemetryCorrupted: Boolean(body.eedTelemetryCorrupted),
          tenantNotifiedAt: body.tenantNotifiedAt || null,
          nis2EarlyWarningFiledAt: body.nis2EarlyWarningFiledAt || null,
          nis2AssessmentFiledAt: body.nis2AssessmentFiledAt || null,
          status: 'OPEN',
          createdBy: actor.id,
          createdAt: new Date().toISOString(),
        };
        const analysis = computeIncidentExposure(inc, fac);
        state.incidents.unshift(inc);
        const cert = issueTypedCertificate(state, 'DCIN1', {
          facilityId: fac.id,
          incidentId: inc.id,
          category: inc.category,
          detectedAt: inc.detectedAt,
          nis2EarlyWarningDeadline: analysis.clocks.nis2EarlyWarningDeadline,
          totalExposureEurCents: analysis.exposure.totalExposureEurCents,
        });
        appendAuditEvent(state, 'INCIDENT_LOGGED', actor, {
          incidentId: inc.id,
          facilityId: fac.id,
          totalExposureEurCents: analysis.exposure.totalExposureEurCents,
        });
        persist();
        await notify('incident.logged', { incidentId: inc.id, facilityId: fac.id, severity: inc.severity });
        return sendJson(res, 201, { incident: inc, analysis, certificate: cert });
      }

      const incNotifyMatch = /^\/api\/incidents\/([^/]+)\/notify$/.exec(pathname);
      if (method === 'POST' && incNotifyMatch) {
        requirePermission(actor, 'incidents:write');
        const incId = decodeURIComponent(incNotifyMatch[1]);
        const inc = (state.incidents || []).find((i) => i.id === incId);
        if (!inc) {
          const err = new Error(`Incident "${incId}" not found`);
          err.status = 404;
          err.code = 'INCIDENT_NOT_FOUND';
          throw err;
        }
        const body = await readJsonBody(req);
        const nowIso = new Date().toISOString();
        if (body.tenantNotified) inc.tenantNotifiedAt = nowIso;
        if (body.nis2EarlyWarningFiled) inc.nis2EarlyWarningFiledAt = nowIso;
        if (body.nis2AssessmentFiled) inc.nis2AssessmentFiledAt = nowIso;
        if (body.close) {
          requirePermission(actor, 'incidents:close');
          inc.status = 'CLOSED';
          inc.closedAt = nowIso;
        }
        const fac = (state.facilities || []).find((f) => f.id === inc.facilityId) || {};
        const analysis = computeIncidentExposure(inc, fac);
        appendAuditEvent(state, 'INCIDENT_UPDATED', actor, { incidentId: inc.id, status: inc.status });
        persist();
        return sendJson(res, 200, { incident: inc, analysis });
      }

      // MEP/BMS Vendor Dual-Control JIT Access
      if (method === 'GET' && pathname === '/api/vendors') {
        requirePermission(actor, 'vendors:read');
        return sendJson(res, 200, { vendors: state.vendors || [] });
      }

      if (method === 'POST' && pathname === '/api/vendors') {
        requirePermission(actor, 'vendors:approve');
        const body = await readJsonBody(req);
        const fac = (state.facilities || []).find((f) => f.id === body.facilityId);
        if (!fac) {
          const err = new Error(`Facility "${body.facilityId}" not found`);
          err.status = 404;
          err.code = 'FACILITY_NOT_FOUND';
          throw err;
        }
        if (!Boolean(body.cellularModemDisabledVerified)) {
          const err = new Error('Vendor JIT session blocked: cellular modem disablement must be verified');
          err.status = 409;
          err.code = 'VENDOR_CELLULAR_MODEM_BLOCK';
          throw err;
        }
        const ttlMinutes = Math.max(15, Math.min(480, Number(body.ttlMinutes || 120)));
        const vendor = {
          id: randomId('vnd'),
          facilityId: fac.id,
          vendorName: String(body.vendorName || 'MEP Field Contractor').trim(),
          scope: String(body.scope || 'BMS/CDU Scheduled Maintenance').trim(),
          cellularModemDisabledVerified: true,
          dualControlApprover: actor.id,
          jitSessionActive: true,
          jitExpiresAt: new Date(Date.now() + ttlMinutes * 60000).toISOString(),
          status: 'ACTIVE_JIT',
          createdAt: new Date().toISOString(),
        };
        state.vendors.unshift(vendor);
        const cert = issueTypedCertificate(state, 'DCVN1', {
          facilityId: fac.id,
          vendorId: vendor.id,
          vendorName: vendor.vendorName,
          jitExpiresAt: vendor.jitExpiresAt,
          dualControlApprover: actor.id,
        });
        appendAuditEvent(state, 'VENDOR_JIT_GRANTED', actor, { vendorId: vendor.id, facilityId: fac.id, ttlMinutes });
        persist();
        return sendJson(res, 201, { vendor, certificate: cert });
      }

      // Compensating Waivers (Rejects Non-Waivable Safety Invariants)
      if (method === 'GET' && pathname === '/api/waivers') {
        requirePermission(actor, 'waivers:read');
        return sendJson(res, 200, { waivers: state.waivers || [] });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        requirePermission(actor, 'waivers:approve');
        const body = await readJsonBody(req);
        const controlId = String(body.controlId || '').toUpperCase();
        if (NON_WAIVABLE_CONTROLS.has(controlId)) {
          const err = new Error(`Waiver rejected: "${controlId}" is a non-waivable life-safety / segmentation invariant`);
          err.status = 409;
          err.code = 'NON_WAIVABLE_SAFETY_INVARIANT';
          throw err;
        }
        const days = Math.max(1, Math.min(90, Number(body.durationDays || 30)));
        const waiver = {
          id: randomId('wvr'),
          facilityId: String(body.facilityId),
          controlId,
          compensatingControl: String(body.compensatingControl || '').trim(),
          status: 'APPROVED',
          approvedBy: actor.id,
          createdAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + days * 86400000).toISOString(),
        };
        if (waiver.compensatingControl.length < 10) {
          const err = new Error('Compensating control justification must be at least 10 characters');
          err.status = 400;
          err.code = 'INVALID_COMPENSATING_CONTROL';
          throw err;
        }
        state.waivers.unshift(waiver);
        const cert = issueTypedCertificate(state, 'DCWV1', {
          facilityId: waiver.facilityId,
          waiverId: waiver.id,
          controlId: waiver.controlId,
          expiresAt: waiver.expiresAt,
        });
        appendAuditEvent(state, 'WAIVER_APPROVED', actor, { waiverId: waiver.id, controlId: waiver.controlId });
        persist();
        return sendJson(res, 201, { waiver, certificate: cert });
      }

      // Radar Sweep
      if (method === 'POST' && pathname === '/api/radar/sweep') {
        requirePermission(actor, 'radar:run');
        const report = runRadarSweep(state);
        appendAuditEvent(state, 'RADAR_SWEEP_COMPLETED', actor, {
          findingCount: report.findingCount,
          criticalCount: report.criticalCount,
        });
        persist();
        await notify('radar.sweep', { findingCount: report.findingCount, criticalCount: report.criticalCount });
        return sendJson(res, 200, report);
      }

      // 10-Year AES-256-GCM Evidence Vault
      if (method === 'GET' && pathname === '/api/vault') {
        requirePermission(actor, 'vault:read');
        const records = ((state.vault && state.vault.records) || []).map(sanitizeVaultMeta);
        return sendJson(res, 200, {
          activeKekId: state.vault ? state.vault.activeKekId : null,
          records,
        });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        requirePermission(actor, 'vault:write');
        const body = await readJsonBody(req);
        const meta = storeVaultDocument(state, body, actor);
        appendAuditEvent(state, 'VAULT_STORED', actor, { recordId: meta.id, facilityId: meta.facilityId, retentionMonths: meta.retentionMonths });
        persist();
        return sendJson(res, 201, { record: meta });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        requirePermission(actor, 'vault:rotate');
        const resRot = rotateVaultKek(state, actor);
        appendAuditEvent(state, 'VAULT_KEK_ROTATED', actor, resRot);
        persist();
        return sendJson(res, 200, resRot);
      }

      const vaultDecryptMatch = /^\/api\/vault\/([^/]+)\/decrypt$/.exec(pathname);
      if (method === 'POST' && vaultDecryptMatch) {
        requirePermission(actor, 'vault:decrypt');
        const recordId = decodeURIComponent(vaultDecryptMatch[1]);
        const doc = decryptVaultDocument(state, recordId);
        appendAuditEvent(state, 'VAULT_DECRYPTED', actor, { recordId });
        persist();
        return sendJson(res, 200, { record: doc });
      }

      const vaultHoldMatch = /^\/api\/vault\/([^/]+)\/legal-hold$/.exec(pathname);
      if (method === 'POST' && vaultHoldMatch) {
        requirePermission(actor, 'vault:hold');
        const recordId = decodeURIComponent(vaultHoldMatch[1]);
        const body = await readJsonBody(req);
        const meta = setVaultLegalHold(state, recordId, Boolean(body.legalHold), body.reason);
        appendAuditEvent(state, 'VAULT_LEGAL_HOLD_UPDATED', actor, { recordId, legalHold: meta.legalHold });
        persist();
        return sendJson(res, 200, { record: meta });
      }

      const vaultShredMatch = /^\/api\/vault\/([^/]+)\/shred$/.exec(pathname);
      if (method === 'POST' && vaultShredMatch) {
        requirePermission(actor, 'vault:shred');
        const recordId = decodeURIComponent(vaultShredMatch[1]);
        const body = await readJsonBody(req);
        let overrideRetention = false;
        let overrideReason = null;
        if (body.overrideRetention) {
          const esig = requireTwoFactorEsig(actor, body.esigPin, body.reason);
          overrideRetention = true;
          overrideReason = esig.reason;
        }
        const meta = shredVaultDocument(state, recordId, { overrideRetention, overrideReason });
        appendAuditEvent(state, 'VAULT_SHREDDED', actor, { recordId, overrideRetention });
        persist();
        return sendJson(res, 200, { record: meta });
      }

      // Certificates & Signing Key Rotation
      if (method === 'GET' && pathname === '/api/certificates') {
        requirePermission(actor, 'overview:read');
        return sendJson(res, 200, { certificates: state.certificates || [] });
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        requirePermission(actor, 'keys:rotate');
        const nextKey = rotateSigningKey(state, actor);
        appendAuditEvent(state, 'SIGNING_KEY_ROTATED', actor, { newKid: nextKey.kid });
        persist();
        return sendJson(res, 200, { newKid: nextKey.kid, jwks: getJwksDocument(state) });
      }

      // Portal Token Administration
      if (method === 'GET' && pathname === '/api/portal/tokens') {
        requirePermission(actor, 'portal:admin');
        return sendJson(res, 200, { portalTokens: state.portalTokens || [] });
      }

      if (method === 'POST' && pathname === '/api/portal/tokens') {
        requirePermission(actor, 'portal:admin');
        const body = await readJsonBody(req);
        const rec = createPortalToken(state, body, actor);
        appendAuditEvent(state, 'PORTAL_TOKEN_CREATED', actor, { tokenId: rec.id, audience: rec.audience });
        persist();
        return sendJson(res, 201, { portalToken: rec });
      }

      // Webhooks (SSRF-Hardened + Secret Redaction)
      if (method === 'GET' && pathname === '/api/webhooks') {
        requirePermission(actor, 'webhooks:read');
        return sendJson(res, 200, { webhooks: (state.webhooks || []).map(sanitizeWebhook) });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requirePermission(actor, 'webhooks:write');
        const body = await readJsonBody(req);
        const hook = createWebhook(state, body, webhookOptions);
        appendAuditEvent(state, 'WEBHOOK_CREATED', actor, { webhookId: hook.id, url: hook.url });
        persist();
        return sendJson(res, 201, {
          webhook: sanitizeWebhook(hook),
          secretOnce: hook.secret,
        });
      }

      const whRotateMatch = /^\/api\/webhooks\/([^/]+)\/rotate-secret$/.exec(pathname);
      if (method === 'POST' && whRotateMatch) {
        requirePermission(actor, 'webhooks:write');
        const whId = decodeURIComponent(whRotateMatch[1]);
        const body = await readJsonBody(req);
        const hook = rotateWebhookSecret(state, whId, Number(body.graceSeconds || 86400));
        appendAuditEvent(state, 'WEBHOOK_SECRET_ROTATED', actor, { webhookId: hook.id });
        persist();
        return sendJson(res, 200, { webhook: sanitizeWebhook(hook), secretOnce: hook.secret });
      }

      if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
        requirePermission(actor, 'webhooks:read');
        return sendJson(res, 200, { deliveries: state.webhookDeliveries || [] });
      }

      const whReplayMatch = /^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/.exec(pathname);
      if (method === 'POST' && whReplayMatch) {
        requirePermission(actor, 'webhooks:write');
        const delId = decodeURIComponent(whReplayMatch[1]);
        const delivery = await replayDelivery(state, delId, webhookOptions);
        persist();
        return sendJson(res, 200, { delivery });
      }

      // Exports: Printable A4 HTML Dossier (SHA-256 CSP) & OWASP Formula-Neutralized CSV
      const dossierMatch = /^\/api\/exports\/dossier\/([^/]+)$/.exec(pathname);
      if (method === 'GET' && dossierMatch) {
        requirePermission(actor, 'exports:read');
        const facilityId = decodeURIComponent(dossierMatch[1]);
        const { html, cspHeader } = buildA4DossierHtml(state, facilityId);
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': cspHeader,
          'X-Content-Type-Options': 'nosniff',
          'X-Frame-Options': 'DENY',
          'Referrer-Policy': 'no-referrer',
        });
        res.end(html);
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/controls.csv') {
        requirePermission(actor, 'exports:read');
        const facilityId = reqUrl.searchParams.get('facilityId');
        const csv = buildControlsCsv(state, facilityId);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="dcsecforge-controls.csv"',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end(csv);
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/eed.csv') {
        requirePermission(actor, 'exports:read');
        const facilityId = reqUrl.searchParams.get('facilityId');
        const csv = buildEedCsv(state, facilityId);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="dcsecforge-eed-2024-1364.csv"',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end(csv);
        return;
      }

      // Tamper-Evident Audit Ledger
      if (method === 'GET' && pathname === '/api/audit-log') {
        requirePermission(actor, 'audit:read');
        const limit = Math.max(1, Math.min(200, Number(reqUrl.searchParams.get('limit') || 50)));
        return sendJson(res, 200, {
          chain: verifyAuditChain(state.auditLog),
          entries: (state.auditLog || []).slice(-limit).reverse(),
        });
      }

      sendJson(res, 404, { error: { code: 'NOT_FOUND', message: `Route ${method} ${pathname} not found` } });
    } catch (err) {
      sendError(res, err);
    }
  });

  server._dcsecState = state;
  server._dcsecStore = store;
  server._dcsecSse = sse;
  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4158);
  const host = process.env.HOST || '127.0.0.1';
  const srv = createServer({
    stateFile: process.env.DCSECFORGE_STATE_FILE || undefined,
    allowLoopbackWebhooks: process.env.DCSECFORGE_ALLOW_LOOPBACK_WEBHOOKS === '1',
  });
  srv.listen(port, host, () => {
    console.log(`DCSecForge v1.0.0 listening on http://${host}:${port}`);
  });
}

module.exports = { createServer };
