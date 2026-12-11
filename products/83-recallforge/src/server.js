'use strict';

const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const {
  randomId,
  assertNoPrototypePollution,
  hasPermission,
  canAccessRegion,
  securityHeaders,
  getJwks,
  rotateSigningKeys,
  verifyCertificateWithJwks,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  appendAudit,
  verifyAuditChain,
  actorLabel,
} = require('./security');
const {
  REGULATORY_AUTHORITIES,
  EFFECTIVENESS_LEVELS,
  evaluateHealthHazard,
  lintRecallStrategy,
  createRecall,
  approveAndLaunchRecall,
} = require('./triage-engine');
const {
  registerLot,
  registerShipment,
  dispatchRecallNotices,
  recordEffectivenessResponse,
  recordFollowUpAttempt,
  computeMassBalance,
} = require('./traceability-engine');
const {
  submitAgencyFiling,
  certifyAgencyFiling,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  closeAndTerminateRecall,
  setGlobalFreeze,
  evaluateRecallGate,
  runPostureRadar,
  computeOverview,
} = require('./regulatory-engine');
const {
  ensureVaultState,
  storeVaultDocument,
  sanitizeVaultMeta,
  decryptVaultDocument,
  rotateVaultKek,
  setLegalHold,
  shredVaultDocument,
} = require('./vault-engine');
const {
  createWebhookEndpoint,
  rotateWebhookSecret,
  dispatchEvent,
  replayDelivery,
} = require('./webhook-engine');
const {
  exportRecallsCsv,
  exportShipmentsCsv,
  exportFilingsCsv,
  exportAgencyDossierText,
  exportAuditPackHtml,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const STATIC_FILES = {
  '/': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/index.html': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/portal': { file: 'portal.html', type: 'text/html; charset=utf-8' },
  '/portal.html': { file: 'portal.html', type: 'text/html; charset=utf-8' },
  '/styles.css': { file: 'styles.css', type: 'text/css; charset=utf-8' },
  '/app.js': { file: 'app.js', type: 'application/javascript; charset=utf-8' },
  '/portal.js': { file: 'portal.js', type: 'application/javascript; charset=utf-8' },
  '/widget.js': { file: 'widget.js', type: 'application/javascript; charset=utf-8' },
};

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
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
      if (chunks.length === 0) return resolve({});
      const text = Buffer.concat(chunks).toString('utf8').trim();
      if (!text) return resolve({});
      try {
        const parsed = JSON.parse(text);
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') {
          reject(err);
          return;
        }
        const bad = new Error('Malformed JSON payload');
        bad.status = 400;
        bad.code = 'INVALID_JSON';
        reject(bad);
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...securityHeaders(),
    ...extraHeaders,
  });
  res.end(body);
}

function sendBuffer(res, status, buf, contentType, extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    ...securityHeaders(),
    ...extraHeaders,
  });
  res.end(buf);
}

function authenticateApiKey(state, req, urlObj) {
  const headerKey = req.headers['x-api-key'];
  const authHeader = req.headers.authorization || '';
  const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  const queryKey = urlObj.searchParams.get('apiKey') || '';
  const key = String(headerKey || bearer || queryKey || '').trim();
  if (!key) return null;
  const actor = state.apiKeys?.[key];
  return actor ? { ...actor, apiKey: key } : null;
}

function sanitizeDistributorShipment(shp, recall) {
  return {
    id: shp.id,
    recallId: shp.recallId,
    recallCode: recall?.recallCode || '',
    sku: shp.sku,
    productName: recall?.productName || '',
    defectSummary: recall?.defectSummary || '',
    recallClass: recall?.recallClass || '',
    effectivenessLevel: recall?.effectivenessLevel || '',
    subRecallInstructions: Boolean(recall?.subRecallInstructions),
    lotNumber: shp.lotNumber,
    region: shp.region,
    distributorId: shp.distributorId,
    distributorName: shp.distributorName,
    shippedUnits: shp.shippedUnits,
    noticeStatus: shp.noticeStatus,
    noticeDispatchedAt: shp.noticeDispatchedAt,
    responseStatus: shp.responseStatus,
    respondedAt: shp.respondedAt,
    returnedUnits: shp.returnedUnits,
    destroyedUnits: shp.destroyedUnits,
    correctedUnits: shp.correctedUnits,
    verifiedZeroStockUnits: shp.verifiedZeroStockUnits,
    soldToEndUserUnits: shp.soldToEndUserUnits,
    subRecallSent: shp.subRecallSent,
    destructionProofRef: shp.destructionProofRef,
    notes: shp.notes,
  };
}

function createRecallForgeServer(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'recallforge-state.json');
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  const emitEvent = async (eventName, payload) => {
    sseHub.broadcast(eventName, payload);
    const deliveries = await dispatchEvent(store.getState(), eventName, payload, {
      allowLocalhost: allowLocalhostWebhooks,
    });
    if (deliveries.length > 0) store.save();
    return deliveries;
  };

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = urlObj.pathname;
      const method = req.method.toUpperCase();

      // Static files
      if (method === 'GET' && STATIC_FILES[pathname]) {
        const entry = STATIC_FILES[pathname];
        const fullPath = path.join(PUBLIC_DIR, entry.file);
        const content = fs.readFileSync(fullPath);
        sendBuffer(res, 200, content, entry.type);
        return;
      }

      // Public endpoints
      if (method === 'GET' && pathname === '/api/health') {
        const st = store.getState();
        sendJson(res, 200, {
          ok: true,
          product: 'RecallForge',
          version: st.meta?.version || '1.0.0',
          recalls: (st.recalls || []).length,
          globalFreeze: Boolean(st.governance?.globalFreeze),
          timestamp: new Date().toISOString(),
        });
        return;
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        sendJson(res, 200, getJwks(store.getState()));
        return;
      }

      if (method === 'GET' && pathname === '/metrics') {
        const st = store.getState();
        const ov = computeOverview(st);
        const lines = [
          '# HELP recallforge_recalls_total Total registered recalls',
          '# TYPE recallforge_recalls_total gauge',
          `recallforge_recalls_total ${ov.totalRecalls}`,
          '# HELP recallforge_recalls_active Active unclosed recalls',
          '# TYPE recallforge_recalls_active gauge',
          `recallforge_recalls_active ${ov.activeRecalls}`,
          '# HELP recallforge_class1_active Active Class I life-threatening recalls',
          '# TYPE recallforge_class1_active gauge',
          `recallforge_class1_active ${ov.activeClass1Count}`,
          '# HELP recallforge_shipments_responded Distributor shipments verified',
          '# TYPE recallforge_shipments_responded gauge',
          `recallforge_shipments_responded ${ov.respondedShipments}`,
          '# HELP recallforge_shipments_non_responsive Non-responsive escalated consignees',
          '# TYPE recallforge_shipments_non_responsive gauge',
          `recallforge_shipments_non_responsive ${ov.nonResponsiveShipments}`,
          '# HELP recallforge_global_freeze Global stop-ship freeze status',
          '# TYPE recallforge_global_freeze gauge',
          `recallforge_global_freeze ${ov.globalFreeze ? 1 : 0}`,
        ];
        sendBuffer(res, 200, Buffer.from(`${lines.join('\n')}\n`, 'utf8'), 'text/plain; version=0.0.4; charset=utf-8');
        return;
      }

      // Public zero-leakage safety widget posture & lot check
      if (method === 'GET' && pathname === '/api/widget/posture') {
        const st = store.getState();
        const publicAlerts = (st.recalls || [])
          .filter((r) => r.status === 'ACTIVE_RECALL' && r.publicPressRelease)
          .map((r) => ({
            recallCode: r.recallCode,
            sku: r.sku,
            productName: r.productName,
            recallClass: r.recallClass,
            region: r.region,
            defectSummary: r.defectSummary,
            launchedAt: r.launchedAt,
          }));
        sendJson(res, 200, {
          product: 'RecallForge',
          company: st.meta?.company || 'RecallForge OEM',
          activePublicAlertsCount: publicAlerts.length,
          activePublicAlerts: publicAlerts,
          postureGrade: st.governance?.lastRadarSummary?.grade || 'B',
          updatedAt: new Date().toISOString(),
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/widget/lot-check') {
        const st = store.getState();
        const lotNumber = String(urlObj.searchParams.get('lotNumber') || '').trim().toUpperCase();
        if (!lotNumber) {
          sendJson(res, 400, { error: 'lotNumber query param required', code: 'LOT_NUMBER_REQUIRED' });
          return;
        }
        const matched = (st.lots || []).find((l) => l.lotNumber === lotNumber);
        const parent = matched ? (st.recalls || []).find((r) => r.id === matched.recallId) : null;
        const recalled = Boolean(parent && parent.status !== 'TERMINATED_CLOSED');
        sendJson(res, 200, {
          lotNumber,
          recalled,
          status: recalled ? 'RECALLED_DO_NOT_USE' : 'CLEAR',
          recallCode: recalled ? parent.recallCode : null,
          recallClass: recalled ? parent.recallClass : null,
          productName: recalled ? parent.productName : null,
          defectSummary: recalled ? parent.defectSummary : null,
        });
        return;
      }

      // Public Distributor Portal authentication (Salted Scrypt PIN -> RFDP1)
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const inviteId = String(body.inviteId || '').trim();
        const pin = String(body.pin || '').trim();
        const st = store.getState();
        const invite = (st.portalInvites || []).find((i) => i.id === inviteId && i.active);
        if (!invite || !verifyPin(pin, invite.pinHash)) {
          sendJson(res, 401, { error: 'Invalid distributor invite or PIN', code: 'PORTAL_AUTH_FAILED' });
          return;
        }
        const issued = issuePortalToken(st, {
          inviteId: invite.id,
          distributorId: invite.distributorId,
          distributorName: invite.distributorName,
          recallId: invite.recallId,
          region: invite.region,
        });
        appendAudit(st, {
          action: 'portal.distributor_authenticated',
          actor: { id: invite.distributorId, name: invite.distributorName, role: 'EXTERNAL_DISTRIBUTOR' },
          region: invite.region,
          targetId: invite.id,
          details: { distributorId: invite.distributorId, jti: issued.jti },
        });
        store.save();
        sendJson(res, 200, {
          token: issued.token,
          jti: issued.jti,
          expiresAt: issued.expiresAt,
          distributor: {
            distributorId: invite.distributorId,
            distributorName: invite.distributorName,
            region: invite.region,
          },
        });
        return;
      }

      // External Distributor Portal protected endpoints (RFDP1 bearer token)
      if (
        (method === 'GET' && pathname === '/api/portal/shipments') ||
        (method === 'POST' && /^\/api\/portal\/shipments\/[^/]+\/respond$/.test(pathname))
      ) {
        const authHeader = req.headers.authorization || '';
        const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
        const st = store.getState();
        const verified = verifyPortalToken(st, token);
        if (!verified.valid) {
          sendJson(res, 401, { error: 'Distributor portal session invalid or revoked', code: verified.code });
          return;
        }
        const claims = verified.payload;

        if (method === 'GET' && pathname === '/api/portal/shipments') {
          const ownShipments = (st.shipments || [])
            .filter((s) => s.distributorId === claims.distributorId)
            .map((s) => {
              const parent = (st.recalls || []).find((r) => r.id === s.recallId);
              return sanitizeDistributorShipment(s, parent);
            });
          sendJson(res, 200, {
            distributorId: claims.distributorId,
            distributorName: claims.distributorName,
            shipments: ownShipments,
          });
          return;
        }

        const shipmentId = pathname.split('/')[4];
        const target = (st.shipments || []).find((s) => s.id === shipmentId);
        if (!target) {
          sendJson(res, 404, { error: 'Shipment not found', code: 'SHIPMENT_NOT_FOUND' });
          return;
        }
        if (target.distributorId !== claims.distributorId) {
          sendJson(res, 403, {
            error: 'Cross-distributor access forbidden',
            code: 'PORTAL_DISTRIBUTOR_ISOLATION',
          });
          return;
        }
        const body = await readJsonBody(req);
        const portalActor = {
          id: claims.distributorId,
          name: claims.distributorName,
          email: target.distributorEmail || claims.distributorId,
          role: 'EXTERNAL_DISTRIBUTOR',
        };
        const updated = store.mutate((s) => recordEffectivenessResponse(s, portalActor, shipmentId, body));
        const parent = (store.getState().recalls || []).find((r) => r.id === updated.recallId);
        await emitEvent('effectiveness.response_recorded', {
          shipmentId: updated.id,
          recallId: updated.recallId,
          distributorId: updated.distributorId,
          source: 'DISTRIBUTOR_PORTAL',
        });
        sendJson(res, 200, { shipment: sanitizeDistributorShipment(updated, parent) });
        return;
      }

      // Offline certificate verification endpoint (public convenience)
      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const result = verifyCertificateWithJwks(body.token, getJwks(store.getState()), body.expectedPrefix || null);
        sendJson(res, 200, result);
        return;
      }

      // All remaining /api/* endpoints require authenticated API key
      if (!pathname.startsWith('/api/')) {
        sendJson(res, 404, { error: 'Not found', code: 'NOT_FOUND' });
        return;
      }

      const st = store.getState();
      const actor = authenticateApiKey(st, req, urlObj);
      if (!actor) {
        sendJson(res, 401, { error: 'Missing or invalid API key', code: 'UNAUTHORIZED' });
        return;
      }

      const requirePerm = (perm) => {
        if (!hasPermission(actor, perm)) {
          const err = new Error(`Role ${actor.role} lacks permission: ${perm}`);
          err.status = 403;
          err.code = 'FORBIDDEN_ROLE';
          throw err;
        }
      };

      const requireRegion = (region) => {
        if (!canAccessRegion(actor, region)) {
          const err = new Error(`Actor region scope forbids access to region: ${region}`);
          err.status = 403;
          err.code = 'REGION_SCOPE_FORBIDDEN';
          throw err;
        }
      };

      // Live SSE stream
      if (method === 'GET' && pathname === '/api/events') {
        requirePerm('overview:read');
        sseHub.subscribe(req, res);
        return;
      }

      // Overview & Authority Reference
      if (method === 'GET' && pathname === '/api/overview') {
        requirePerm('overview:read');
        const ov = computeOverview(st);
        const scopedSummaries = ov.recallSummaries.filter((r) => canAccessRegion(actor, r.region));
        sendJson(res, 200, {
          ...ov,
          recallSummaries: scopedSummaries,
          actor: { name: actor.name, role: actor.role, regionScope: actor.regionScope },
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/authorities') {
        requirePerm('overview:read');
        sendJson(res, 200, {
          authorities: Object.values(REGULATORY_AUTHORITIES),
          effectivenessLevels: Object.values(EFFECTIVENESS_LEVELS),
        });
        return;
      }

      // HHE Triage & Strategy Lint
      if (method === 'POST' && pathname === '/api/hhe/evaluate') {
        requirePerm('recalls:read');
        const body = await readJsonBody(req);
        sendJson(res, 200, { hhe: evaluateHealthHazard(body) });
        return;
      }

      if (method === 'POST' && pathname === '/api/strategy/lint') {
        requirePerm('recalls:read');
        const body = await readJsonBody(req);
        sendJson(res, 200, lintRecallStrategy(body));
        return;
      }

      // Recalls CRUD & Dual-Control Launch / Termination
      if (method === 'GET' && pathname === '/api/recalls') {
        requirePerm('recalls:read');
        const recalls = (st.recalls || [])
          .filter((r) => canAccessRegion(actor, r.region))
          .map((r) => ({ ...r, massBalance: computeMassBalance(st, r.id) }));
        sendJson(res, 200, { recalls });
        return;
      }

      if (method === 'POST' && pathname === '/api/recalls') {
        requirePerm('recalls:write');
        const body = await readJsonBody(req);
        const hhePreview = evaluateHealthHazard(body);
        requireRegion(body.region || hhePreview.region);
        const recall = store.mutate((s) => createRecall(s, actor, body));
        await emitEvent('recall.draft_created', { recallId: recall.id, recallCode: recall.recallCode });
        sendJson(res, 201, { recall });
        return;
      }

      const recallDetailMatch = pathname.match(/^\/api\/recalls\/([^/]+)$/);
      if (method === 'GET' && recallDetailMatch) {
        requirePerm('recalls:read');
        const recall = (st.recalls || []).find((r) => r.id === recallDetailMatch[1]);
        if (!recall) {
          sendJson(res, 404, { error: 'Recall not found', code: 'RECALL_NOT_FOUND' });
          return;
        }
        requireRegion(recall.region);
        sendJson(res, 200, {
          recall,
          massBalance: computeMassBalance(st, recall.id),
          lots: (st.lots || []).filter((l) => l.recallId === recall.id),
          shipments: (st.shipments || []).filter((s) => s.recallId === recall.id),
          filings: (st.filings || []).filter((f) => f.recallId === recall.id),
        });
        return;
      }

      const recallLaunchMatch = pathname.match(/^\/api\/recalls\/([^/]+)\/launch$/);
      if (method === 'POST' && recallLaunchMatch) {
        requirePerm('recalls:approve');
        const target = (st.recalls || []).find((r) => r.id === recallLaunchMatch[1]);
        if (!target) {
          sendJson(res, 404, { error: 'Recall not found', code: 'RECALL_NOT_FOUND' });
          return;
        }
        requireRegion(target.region);
        const body = await readJsonBody(req);
        const recall = store.mutate((s) => approveAndLaunchRecall(s, actor, target.id, body));
        await emitEvent('recall.launched', {
          recallId: recall.id,
          recallCode: recall.recallCode,
          recallClass: recall.recallClass,
          region: recall.region,
        });
        sendJson(res, 200, { recall, certificate: recall.launchCertificate });
        return;
      }

      const recallDispatchMatch = pathname.match(/^\/api\/recalls\/([^/]+)\/dispatch-notices$/);
      if (method === 'POST' && recallDispatchMatch) {
        requirePerm('notices:dispatch');
        const target = (st.recalls || []).find((r) => r.id === recallDispatchMatch[1]);
        if (!target) {
          sendJson(res, 404, { error: 'Recall not found', code: 'RECALL_NOT_FOUND' });
          return;
        }
        requireRegion(target.region);
        const body = await readJsonBody(req);
        const result = store.mutate((s) => dispatchRecallNotices(s, actor, target.id, body));
        await emitEvent('notices.dispatched', result);
        sendJson(res, 200, result);
        return;
      }

      const recallMassMatch = pathname.match(/^\/api\/recalls\/([^/]+)\/mass-balance$/);
      if (method === 'GET' && recallMassMatch) {
        requirePerm('recalls:read');
        const target = (st.recalls || []).find((r) => r.id === recallMassMatch[1]);
        if (!target) {
          sendJson(res, 404, { error: 'Recall not found', code: 'RECALL_NOT_FOUND' });
          return;
        }
        requireRegion(target.region);
        sendJson(res, 200, { massBalance: computeMassBalance(st, target.id) });
        return;
      }

      const recallCloseMatch = pathname.match(/^\/api\/recalls\/([^/]+)\/close$/);
      if (method === 'POST' && recallCloseMatch) {
        requirePerm('recalls:close');
        const target = (st.recalls || []).find((r) => r.id === recallCloseMatch[1]);
        if (!target) {
          sendJson(res, 404, { error: 'Recall not found', code: 'RECALL_NOT_FOUND' });
          return;
        }
        requireRegion(target.region);
        const body = await readJsonBody(req);
        const result = store.mutate((s) => closeAndTerminateRecall(s, actor, target.id, body));
        await emitEvent('recall.terminated_closed', {
          recallId: target.id,
          recallCode: target.recallCode,
          massBalanceBps: result.massBalance.massBalanceBps,
        });
        sendJson(res, 200, result);
        return;
      }

      // Lots & Shipments
      if (method === 'GET' && pathname === '/api/lots') {
        requirePerm('lots:read');
        const recallId = urlObj.searchParams.get('recallId');
        const lots = (st.lots || []).filter(
          (l) => canAccessRegion(actor, l.region) && (!recallId || l.recallId === recallId)
        );
        sendJson(res, 200, { lots });
        return;
      }

      if (method === 'POST' && pathname === '/api/lots') {
        requirePerm('lots:write');
        const body = await readJsonBody(req);
        const parent = (st.recalls || []).find((r) => r.id === body.recallId);
        if (parent) requireRegion(parent.region);
        const lot = store.mutate((s) => registerLot(s, actor, body));
        sendJson(res, 201, { lot });
        return;
      }

      if (method === 'GET' && pathname === '/api/shipments') {
        requirePerm('shipments:read');
        const recallId = urlObj.searchParams.get('recallId');
        const shipments = (st.shipments || []).filter(
          (s) => canAccessRegion(actor, s.region) && (!recallId || s.recallId === recallId)
        );
        sendJson(res, 200, { shipments });
        return;
      }

      if (method === 'POST' && pathname === '/api/shipments') {
        requirePerm('shipments:write');
        const body = await readJsonBody(req);
        const parent = (st.recalls || []).find((r) => r.id === body.recallId);
        if (parent) requireRegion(body.region || parent.region);
        const shipment = store.mutate((s) => registerShipment(s, actor, body));
        sendJson(res, 201, { shipment });
        return;
      }

      const shpRespondMatch = pathname.match(/^\/api\/shipments\/([^/]+)\/respond$/);
      if (method === 'POST' && shpRespondMatch) {
        requirePerm('shipments:write');
        const shp = (st.shipments || []).find((s) => s.id === shpRespondMatch[1]);
        if (!shp) {
          sendJson(res, 404, { error: 'Shipment not found', code: 'SHIPMENT_NOT_FOUND' });
          return;
        }
        requireRegion(shp.region);
        const body = await readJsonBody(req);
        const updated = store.mutate((s) => recordEffectivenessResponse(s, actor, shp.id, body));
        await emitEvent('effectiveness.response_recorded', {
          shipmentId: updated.id,
          recallId: updated.recallId,
          distributorId: updated.distributorId,
        });
        sendJson(res, 200, { shipment: updated });
        return;
      }

      const shpFollowUpMatch = pathname.match(/^\/api\/shipments\/([^/]+)\/followup$/);
      if (method === 'POST' && shpFollowUpMatch) {
        requirePerm('shipments:write');
        const shp = (st.shipments || []).find((s) => s.id === shpFollowUpMatch[1]);
        if (!shp) {
          sendJson(res, 404, { error: 'Shipment not found', code: 'SHIPMENT_NOT_FOUND' });
          return;
        }
        requireRegion(shp.region);
        const body = await readJsonBody(req);
        const updated = store.mutate((s) => recordFollowUpAttempt(s, actor, shp.id, body));
        sendJson(res, 200, { shipment: updated });
        return;
      }

      // Regulatory Agency Filings
      if (method === 'GET' && pathname === '/api/filings') {
        requirePerm('filings:read');
        const filings = (st.filings || []).filter((f) => canAccessRegion(actor, f.region));
        sendJson(res, 200, { filings });
        return;
      }

      if (method === 'POST' && pathname === '/api/filings') {
        requirePerm('filings:write');
        const body = await readJsonBody(req);
        const parent = (st.recalls || []).find((r) => r.id === body.recallId);
        if (parent) requireRegion(parent.region);
        const filing = store.mutate((s) => submitAgencyFiling(s, actor, body));
        sendJson(res, 201, { filing });
        return;
      }

      const filingCertMatch = pathname.match(/^\/api\/filings\/([^/]+)\/certify$/);
      if (method === 'POST' && filingCertMatch) {
        requirePerm('filings:certify');
        const target = (st.filings || []).find((f) => f.id === filingCertMatch[1]);
        if (!target) {
          sendJson(res, 404, { error: 'Agency filing not found', code: 'FILING_NOT_FOUND' });
          return;
        }
        requireRegion(target.region);
        const body = await readJsonBody(req);
        const filing = store.mutate((s) => certifyAgencyFiling(s, actor, target.id, body));
        await emitEvent('filing.certified', {
          filingId: filing.id,
          recallId: filing.recallId,
          authority: filing.authority,
        });
        sendJson(res, 200, { filing, certificate: filing.certificate });
        return;
      }

      // Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        requirePerm('waivers:read');
        const waivers = (st.waivers || []).filter((w) => canAccessRegion(actor, w.region));
        sendJson(res, 200, { waivers });
        return;
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        requirePerm('waivers:write');
        const body = await readJsonBody(req);
        const parent = (st.recalls || []).find((r) => r.id === body.recallId);
        if (parent) requireRegion(parent.region);
        const waiver = store.mutate((s) => requestWaiver(s, actor, body));
        sendJson(res, 201, { waiver });
        return;
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        requirePerm('waivers:approve');
        const target = (st.waivers || []).find((w) => w.id === waiverApproveMatch[1]);
        if (!target) {
          sendJson(res, 404, { error: 'Waiver not found', code: 'WAIVER_NOT_FOUND' });
          return;
        }
        requireRegion(target.region);
        const waiver = store.mutate((s) => approveWaiver(s, actor, target.id));
        sendJson(res, 200, { waiver, certificate: waiver.certificate });
        return;
      }

      const waiverRevokeMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && waiverRevokeMatch) {
        requirePerm('waivers:approve');
        const target = (st.waivers || []).find((w) => w.id === waiverRevokeMatch[1]);
        if (!target) {
          sendJson(res, 404, { error: 'Waiver not found', code: 'WAIVER_NOT_FOUND' });
          return;
        }
        requireRegion(target.region);
        const body = await readJsonBody(req);
        const waiver = store.mutate((s) => revokeWaiver(s, actor, target.id, body.reason));
        sendJson(res, 200, { waiver });
        return;
      }

      // WMS / ERP Stop-Ship Gate, Global Freeze & Posture Radar
      if (method === 'GET' && pathname === '/api/gate/stop-ship') {
        requirePerm('overview:read');
        const gate = evaluateRecallGate(st, {
          sku: urlObj.searchParams.get('sku'),
          lotNumber: urlObj.searchParams.get('lotNumber'),
          region: urlObj.searchParams.get('region'),
        });
        sendJson(res, 200, gate);
        return;
      }

      if (method === 'POST' && pathname === '/api/governance/freeze') {
        requirePerm('governance:freeze');
        const body = await readJsonBody(req);
        const gov = store.mutate((s) => setGlobalFreeze(s, actor, body.enabled, body.reason));
        await emitEvent('governance.freeze_updated', { globalFreeze: gov.globalFreeze, reason: gov.freezeReason });
        sendJson(res, 200, { governance: gov });
        return;
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        requirePerm('radar:run');
        const body = await readJsonBody(req);
        const result = store.mutate((s) => runPostureRadar(s, actor, { force: Boolean(body.force) }));
        await emitEvent('radar.posture_swept', result.summary);
        sendJson(res, 200, result);
        return;
      }

      // 7-Year AES-256-GCM Regulatory Evidence Vault
      if (method === 'GET' && pathname === '/api/vault/documents') {
        requirePerm('vault:read');
        const vault = ensureVaultState(st);
        const documents = vault.documents.filter((d) => canAccessRegion(actor, d.region)).map(sanitizeVaultMeta);
        sendJson(res, 200, { activeKekId: vault.activeKekId, kekCount: vault.keks.length, documents });
        return;
      }

      if (method === 'POST' && pathname === '/api/vault/documents') {
        requirePerm('vault:write');
        const body = await readJsonBody(req);
        requireRegion(body.region || 'US');
        const doc = store.mutate((s) => storeVaultDocument(s, actor, body));
        sendJson(res, 201, { document: doc });
        return;
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        requirePerm('vault:rotate');
        const result = store.mutate((s) => rotateVaultKek(s, actor));
        sendJson(res, 200, result);
        return;
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        requirePerm('vault:decrypt');
        const vault = ensureVaultState(st);
        const doc = vault.documents.find((d) => d.id === vaultDecryptMatch[1]);
        if (doc) requireRegion(doc.region);
        const decrypted = store.mutate((s) => decryptVaultDocument(s, actor, vaultDecryptMatch[1]));
        sendJson(res, 200, decrypted);
        return;
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        requirePerm('vault:hold');
        const body = await readJsonBody(req);
        const updated = store.mutate((s) => setLegalHold(s, actor, vaultHoldMatch[1], body.enabled, body.reason));
        sendJson(res, 200, { document: updated });
        return;
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        requirePerm('vault:shred');
        const body = await readJsonBody(req);
        const updated = store.mutate((s) => shredVaultDocument(s, actor, vaultShredMatch[1], body.reason));
        sendJson(res, 200, { document: updated });
        return;
      }

      // Admin Distributor Portal Invites & Instant JTI Revocation
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requirePerm('portal:admin');
        const invites = (st.portalInvites || [])
          .filter((i) => canAccessRegion(actor, i.region))
          .map(({ pinHash, ...rest }) => rest);
        sendJson(res, 200, { invites });
        return;
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        requirePerm('portal:admin');
        const body = await readJsonBody(req);
        const distributorId = String(body.distributorId || '').trim();
        const distributorName = String(body.distributorName || '').trim();
        const pin = String(body.pin || '').trim();
        if (!distributorId || !distributorName || pin.length < 4) {
          sendJson(res, 400, { error: 'distributorId, distributorName, and pin (>=4 chars) required', code: 'INVALID_INVITE' });
          return;
        }
        const region = String(body.region || 'US').trim().toUpperCase();
        requireRegion(region);
        const invite = store.mutate((s) => {
          if (!Array.isArray(s.portalInvites)) s.portalInvites = [];
          const rec = {
            id: randomId('inv'),
            recallId: body.recallId || null,
            distributorId,
            distributorName,
            region,
            pinHash: hashPin(pin),
            active: true,
            createdBy: actorLabel(actor),
            createdAt: new Date().toISOString(),
          };
          s.portalInvites.push(rec);
          appendAudit(s, {
            action: 'portal.invite_created',
            actor,
            region,
            targetId: rec.id,
            details: { distributorId, distributorName },
          });
          return rec;
        });
        const { pinHash, ...safeInvite } = invite;
        sendJson(res, 201, { invite: safeInvite });
        return;
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        requirePerm('portal:admin');
        const body = await readJsonBody(req);
        const jti = String(body.jti || '').trim();
        if (!jti) {
          sendJson(res, 400, { error: 'jti is required', code: 'JTI_REQUIRED' });
          return;
        }
        store.mutate((s) => {
          if (!Array.isArray(s.security.revokedPortalJtis)) s.security.revokedPortalJtis = [];
          if (!s.security.revokedPortalJtis.includes(jti)) s.security.revokedPortalJtis.push(jti);
          appendAudit(s, {
            action: 'portal.token_revoked',
            actor,
            targetId: jti,
            details: { reason: String(body.reason || 'Revoked by admin') },
          });
        });
        sendJson(res, 200, { revoked: true, jti });
        return;
      }

      // Ed25519 JWKS Rotation
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        requirePerm('keys:rotate');
        const jwks = store.mutate((s) => rotateSigningKeys(s, actor));
        sendJson(res, 200, { jwks });
        return;
      }

      // Webhooks & Deliveries
      if (method === 'GET' && pathname === '/api/webhooks') {
        requirePerm('webhooks:read');
        sendJson(res, 200, {
          webhooks: st.webhooks || [],
          deliveries: (st.webhookDeliveries || []).slice(-50).reverse(),
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requirePerm('webhooks:write');
        const body = await readJsonBody(req);
        const webhook = store.mutate((s) =>
          createWebhookEndpoint(s, actor, body, { allowLocalhost: allowLocalhostWebhooks })
        );
        sendJson(res, 201, { webhook });
        return;
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        requirePerm('webhooks:write');
        const webhook = store.mutate((s) => rotateWebhookSecret(s, actor, whRotateMatch[1]));
        sendJson(res, 200, { webhook });
        return;
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requirePerm('webhooks:write');
        const delivery = await replayDelivery(st, actor, whReplayMatch[1], {
          allowLocalhost: allowLocalhostWebhooks,
        });
        store.save();
        sendJson(res, 200, { delivery });
        return;
      }

      // Exports (Raw UTF-8 BOM CSVs, Agency Text Dossier, XSS-Safe A4 HTML Audit Pack)
      if (method === 'GET' && pathname === '/api/exports/recalls.csv') {
        requirePerm('exports:read');
        const buf = exportRecallsCsv(st);
        sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="recallforge-recalls.csv"',
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/shipments.csv') {
        requirePerm('exports:read');
        const buf = exportShipmentsCsv(st);
        sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="recallforge-shipments.csv"',
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/filings.csv') {
        requirePerm('exports:read');
        const buf = exportFilingsCsv(st);
        sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="recallforge-filings.csv"',
        });
        return;
      }

      const dossierMatch = pathname.match(/^\/api\/exports\/agency-dossier\/([^/]+)\.txt$/);
      if (method === 'GET' && dossierMatch) {
        requirePerm('exports:read');
        const target = (st.recalls || []).find((r) => r.id === dossierMatch[1]);
        if (target) requireRegion(target.region);
        const dossier = exportAgencyDossierText(st, dossierMatch[1]);
        sendBuffer(res, 200, Buffer.from(dossier.content, 'utf8'), 'text/plain; charset=utf-8', {
          'X-RecallForge-Dossier-SHA256': dossier.sha256,
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/audit-pack.html') {
        requirePerm('exports:read');
        const region = urlObj.searchParams.get('region');
        if (region) requireRegion(region);
        const html = exportAuditPackHtml(st, { region });
        sendBuffer(res, 200, Buffer.from(html, 'utf8'), 'text/html; charset=utf-8');
        return;
      }

      // Audit Log & Chain Integrity Verification
      if (method === 'GET' && pathname === '/api/audit') {
        requirePerm('audit:read');
        const verification = verifyAuditChain(st.auditLog || []);
        const entries = (st.auditLog || []).filter((e) => !e.region || canAccessRegion(actor, e.region));
        sendJson(res, 200, { verification, entries: entries.slice(-200).reverse() });
        return;
      }

      sendJson(res, 404, { error: 'Endpoint not found', code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      const body = {
        error: err.message || 'Internal server error',
        code: err.code || 'INTERNAL_ERROR',
      };
      if (err.details) body.details = err.details;
      if (err.retryAfterSeconds) body.retryAfterSeconds = err.retryAfterSeconds;
      sendJson(res, status, body);
    }
  });

  server.recallForgeStore = store;
  server.recallForgeSse = sseHub;
  server.on('close', () => sseHub.closeAll());
  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3083);
  const srv = createRecallForgeServer({
    dataFile: process.env.RECALLFORGE_DATA_FILE,
    allowLocalhostWebhooks: process.env.RECALLFORGE_ALLOW_LOCALHOST_WEBHOOKS === '1',
  });
  srv.listen(port, '127.0.0.1', () => {
    process.stdout.write(`RecallForge running on http://127.0.0.1:${port}\n`);
  });
}

module.exports = { createRecallForgeServer };
