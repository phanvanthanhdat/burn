'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const {
  NON_WAIVABLE_CONTROLS,
  CARE_DOMAINS,
  validateFdaSubmissionId,
  validateUdiDi,
  validateMds2DocId,
  evaluateIomtNode,
  evaluateSbomEstarPackage,
  evaluateKevPatchAdvisory,
  computeMedWatchClocks,
} = require('./medsec-engine');
const {
  assertNoPrototypePollution,
  randomId,
  hashSecretPin,
  verifySecretPin,
  getJwksDocument,
  rotateSigningKey,
  signCertificate,
  verifyCertificateWithJwks,
  signPortalToken,
  verifyPortalToken,
  verifyActorEsigReauth,
  appendAudit,
  verifyAuditChain,
  authenticateActor,
  hasPermission,
  canAccessCareDomain,
} = require('./security');
const {
  createDeviceLineWithControls,
  evaluateDeviceLineGate,
  buildMedSecOverview,
} = require('./compliance-engine');
const {
  storeVaultDocument,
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
  buildMedSecDossierBundle,
  exportDeviceLineDossierHtml,
  exportIomtNodesCsv,
  exportIncidentsCsv,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 1024 * 1024;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function applySecurityHeaders(res) {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
}

function sendJson(res, statusCode, payload) {
  applySecurityHeaders(res);
  res.writeHead(statusCode, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(payload));
}

function sendError(res, err) {
  const status = err && Number.isInteger(err.status) ? err.status : 500;
  const code = (err && err.code) || (status >= 500 ? 'INTERNAL_ERROR' : 'BAD_REQUEST');
  sendJson(res, status, { error: (err && err.message) || 'Unexpected error', code });
}

function createHttpError(status, code, message) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  return err;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        req.destroy();
        reject(createHttpError(413, 'PAYLOAD_TOO_LARGE', 'Request payload exceeds 1 MiB limit'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        const parsed = JSON.parse(raw);
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err && err.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(err);
        reject(createHttpError(400, 'INVALID_JSON', 'Malformed JSON body'));
      }
    });
    req.on('error', (err) => reject(err));
  });
}

function enforceDualControl(createdBy, actor, resourceLabel) {
  if (createdBy && actor && createdBy === actor.id) {
    throw createHttpError(
      403,
      'DUAL_CONTROL_SOD_VIOLATION',
      `Separation of Duties violation: creator "${actor.id}" cannot self-approve ${resourceLabel}`
    );
  }
}

function checkRawPathTraversal(rawUrl) {
  const pathOnly = String(rawUrl || '/').split('?')[0];
  let decoded = pathOnly;
  try {
    decoded = decodeURIComponent(pathOnly);
  } catch {
    return true;
  }
  if (
    pathOnly.includes('..') ||
    decoded.includes('..') ||
    pathOnly.includes('\\') ||
    decoded.includes('\\') ||
    decoded.includes('\0')
  ) {
    return true;
  }
  return false;
}

function createMedSecForgeServer(options = {}) {
  const dataFile =
    options.dataFile !== undefined
      ? options.dataFile
      : process.env.MEDSECFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'medsecforge-state.json');
  const allowLoopbackWebhooks = Boolean(
    options.allowLoopbackWebhooks || process.env.MEDSECFORGE_ALLOW_LOOPBACK_WEBHOOKS === '1'
  );

  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  function requireAuth(req, permission) {
    const apiKey =
      req.headers['x-api-key'] ||
      (req.headers.authorization && req.headers.authorization.startsWith('ApiKey ')
        ? req.headers.authorization.slice(7).trim()
        : '');
    const actor = authenticateActor(store.getState(), apiKey);
    if (!actor) throw createHttpError(401, 'UNAUTHORIZED', 'Valid X-API-Key header required');
    if (permission && !hasPermission(actor, permission)) {
      throw createHttpError(403, 'FORBIDDEN_ROLE', `Role "${actor.role}" lacks permission "${permission}"`);
    }
    return actor;
  }

  function getDeviceLineScoped(deviceLineId, actor) {
    const state = store.getState();
    const deviceLine = (state.deviceLines || []).find((d) => d.id === deviceLineId);
    if (!deviceLine) throw createHttpError(404, 'DEVICE_LINE_NOT_FOUND', `Medical device line "${deviceLineId}" not found`);
    if (actor && !canAccessCareDomain(actor, deviceLine.careDomain)) {
      throw createHttpError(
        403,
        'CARE_DOMAIN_FORBIDDEN',
        `Actor careDomain "${actor.careDomain}" cannot access device line in "${deviceLine.careDomain}"`
      );
    }
    return deviceLine;
  }

  function broadcastAndNotify(eventName, payload, careDomain = 'ALL') {
    sseHub.broadcast(eventName, payload, careDomain);
    return emitWebhookEvent(store.getState(), eventName, payload, { allowLoopback: allowLoopbackWebhooks }).then(
      (deliveries) => {
        if (deliveries.length > 0) store.save();
        return deliveries;
      }
    );
  }

  const server = http.createServer(async (req, res) => {
    try {
      const rawUrl = req.url || '/';
      if (checkRawPathTraversal(rawUrl)) {
        return sendError(res, createHttpError(403, 'FORBIDDEN_PATH', 'Path traversal sequence rejected'));
      }

      const urlObj = new URL(rawUrl, 'http://127.0.0.1');
      const pathname = urlObj.pathname;
      const method = req.method || 'GET';

      // --- PUBLIC ROUTES ---
      if (method === 'GET' && pathname === '/health') {
        const st = store.getState();
        return sendJson(res, 200, {
          status: 'ok',
          product: 'MedSecForge',
          version: '1.0.0',
          standards: ['US_FDA_SECTION_524B', 'EU_MDR_MDCG_2019_16', 'IEC_81001_5_1', 'FDA_21CFR803'],
          deviceLines: (st.deviceLines || []).length,
          auditEntries: (st.auditLog || []).length,
          ts: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwksDocument(store.getState()));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const overview = buildMedSecOverview(store.getState(), { careDomain: 'ALL' });
        return sendJson(res, 200, {
          product: 'MedSecForge',
          totalDeviceLines: overview.totalDeviceLines,
          deviceLinesPassed: overview.deviceLinesPassed,
          deviceLinesBlocked: overview.deviceLinesBlocked,
          deviceLinesFrozen: overview.deviceLinesFrozen,
          totalIomtNodes: overview.totalIomtNodes,
          openIncidentsCount: overview.openIncidentsCount,
          evaluatedAt: new Date().toISOString(),
        });
      }

      if (method === 'POST' && pathname === '/api/validators/fda') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateFdaSubmissionId(body.fdaSubmissionId || body.code || ''));
      }

      if (method === 'POST' && pathname === '/api/validators/udi') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateUdiDi(body.udiDi || body.code || ''));
      }

      if (method === 'POST' && pathname === '/api/validators/mds2') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateMds2DocId(body.mds2DocId || body.code || ''));
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const jwks = getJwksDocument(store.getState());
        return sendJson(res, 200, verifyCertificateWithJwks(body.token, body.expectedPrefix || null, jwks));
      }

      // --- EXTERNAL PORTAL AUTH & VIEW (ZERO-LEAKAGE) ---
      if (method === 'POST' && pathname === '/api/portal/authenticate') {
        const body = await readJsonBody(req);
        const state = store.getState();
        const invite = (state.portalInvites || []).find((i) => i.id === body.inviteId);
        if (!invite || invite.status !== 'ACTIVE') {
          throw createHttpError(401, 'INVALID_PORTAL_INVITE', 'Portal invite not found or revoked');
        }
        if (invite.expiresAt && new Date(invite.expiresAt).getTime() < Date.now()) {
          throw createHttpError(401, 'INVITE_EXPIRED', 'Portal invite expired');
        }
        if (!verifySecretPin(body.pin, invite.pinHash)) {
          throw createHttpError(401, 'INVALID_PORTAL_PIN', 'Portal PIN verification failed');
        }
        const signed = signPortalToken(state, {
          inviteId: invite.id,
          deviceLineId: invite.deviceLineId,
          audience: invite.audience,
          recipientName: invite.recipientName,
        });
        store.mutate((st) => {
          appendAudit(st, {
            action: 'PORTAL_AUTHENTICATED',
            actorId: `portal:${invite.id}`,
            actorRole: invite.audience,
            resourceType: 'portal_invite',
            resourceId: invite.id,
            summary: `External ${invite.audience} authenticated for device line ${invite.deviceLineId}`,
          });
        });
        return sendJson(res, 200, {
          token: signed.token,
          jti: signed.payload.jti,
          audience: invite.audience,
          deviceLineId: invite.deviceLineId,
          expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/api/portal/view') {
        const authHeader = req.headers.authorization || '';
        const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
        const verified = verifyPortalToken(store.getState(), token);
        if (!verified.valid) {
          throw createHttpError(401, 'PORTAL_UNAUTHORIZED', `Invalid portal token: ${verified.reason}`);
        }
        const bundle = buildMedSecDossierBundle(store.getState(), verified.payload.deviceLineId);
        return sendJson(res, 200, {
          portalAudience: verified.payload.audience,
          recipientName: verified.payload.recipientName,
          deviceLine: {
            id: bundle.deviceLine.id,
            name: bundle.deviceLine.name,
            manufacturerName: bundle.deviceLine.manufacturerName,
            fdaSubmissionId: bundle.deviceLine.fdaSubmissionId,
            fdaDeviceClass: bundle.deviceLine.fdaDeviceClass,
            udiDi: bundle.deviceLine.udiDi,
            mds2DocId: bundle.deviceLine.mds2DocId,
            careDomain: bundle.deviceLine.careDomain,
            tier: bundle.deviceLine.tier,
            certificationStatus: bundle.deviceLine.certificationStatus,
            certificateToken: bundle.deviceLine.certificateToken,
          },
          gate: bundle.gate,
          controlsSummary: bundle.controls.map((c) => ({
            code: c.code,
            pillar: c.pillar,
            title: c.title,
            status: c.status,
            nonWaivable: c.nonWaivable,
          })),
          iomtNodes: bundle.iomtNodes.map((n) => ({
            id: n.id,
            name: n.name,
            vlanSegment: n.vlanSegment,
            dedicatedIomtVlanIsolated: n.dedicatedIomtVlanIsolated,
            tls13ClinicalTelemetry: n.tls13ClinicalTelemetry,
            signedSecureBootEnabled: n.signedSecureBootEnabled,
            approvalStatus: n.approvalStatus,
            certificateToken: n.certificateToken,
          })),
          sbomPackages: bundle.sbomPackages.map((s) => ({
            id: s.id,
            title: s.title,
            sbomFormat: s.sbomFormat,
            componentCount: s.componentCount,
            zeroUnmitigatedCisaKev: s.zeroUnmitigatedCisaKev,
            approvalStatus: s.approvalStatus,
            certificateToken: s.certificateToken,
          })),
          jwks: bundle.jwks,
        });
      }

      if (method === 'POST' && pathname === '/api/portal/vendor-submission') {
        const authHeader = req.headers.authorization || '';
        const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
        const verified = verifyPortalToken(store.getState(), token);
        if (!verified.valid) {
          throw createHttpError(401, 'PORTAL_UNAUTHORIZED', `Invalid portal token: ${verified.reason}`);
        }
        const body = await readJsonBody(req);
        const mds2Check = validateMds2DocId(body.mds2DocId || 'MDS2-2026-EXTSOUP-0001');
        if (!mds2Check.valid) {
          throw createHttpError(400, 'INVALID_MDS2_DOC_ID', mds2Check.reason);
        }
        const created = store.mutate((st) => {
          const rec = {
            id: randomId('vnd'),
            deviceLineId: verified.payload.deviceLineId,
            vendorName: String(body.vendorName || verified.payload.recipientName || 'External SOUP Vendor').trim(),
            componentCategory: String(body.componentCategory || 'THIRD_PARTY_SOUP_MODULE').trim(),
            mds2DocId: mds2Check.normalized,
            sbomFlowDownVerified: Boolean(body.sbomFlowDownVerified !== false),
            cvdSlaHours: Math.max(1, Number(body.cvdSlaHours || 24)),
            approvalStatus: 'PENDING_APPROVAL',
            certificateToken: null,
            createdBy: `portal:${verified.payload.inviteId}`,
            approvedBy: null,
            approvedAt: null,
            createdAt: new Date().toISOString(),
          };
          st.soupVendors.push(rec);
          appendAudit(st, {
            action: 'PORTAL_SOUP_VENDOR_SUBMITTED',
            actorId: `portal:${verified.payload.inviteId}`,
            actorRole: verified.payload.audience,
            resourceType: 'soup_vendor',
            resourceId: rec.id,
            summary: `External portal submitted SOUP vendor "${rec.vendorName}" (awaiting PSIRT dual-control approval)`,
          });
          return rec;
        });
        await broadcastAndNotify('vendor.submitted', { vendorId: created.id, deviceLineId: created.deviceLineId });
        return sendJson(res, 201, created);
      }

      // --- STATIC FRONTEND ASSETS ---
      if (method === 'GET' && !pathname.startsWith('/api/')) {
        let relPath = pathname === '/' ? 'index.html' : pathname === '/portal' ? 'portal.html' : pathname.slice(1);
        const resolved = path.resolve(PUBLIC_DIR, relPath);
        if (!resolved.startsWith(PUBLIC_DIR + path.sep) && resolved !== PUBLIC_DIR) {
          return sendError(res, createHttpError(403, 'FORBIDDEN_PATH', 'Static asset path outside public root'));
        }
        if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
          const ext = path.extname(resolved).toLowerCase();
          applySecurityHeaders(res);
          res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
          res.end(fs.readFileSync(resolved));
          return;
        }
        return sendError(res, createHttpError(404, 'NOT_FOUND', `Asset "${pathname}" not found`));
      }

      // --- AUTHENTICATED API ROUTES ---
      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, 'overview:read');
        applySecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, actor);
        return;
      }

      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, 'overview:read');
        return sendJson(res, 200, buildMedSecOverview(store.getState(), actor));
      }

      // Device Lines
      if (method === 'GET' && pathname === '/api/devices') {
        const actor = requireAuth(req, 'devices:read');
        const st = store.getState();
        const list = (st.deviceLines || [])
          .filter((d) => canAccessCareDomain(actor, d.careDomain))
          .map((d) => ({ ...d, gate: evaluateDeviceLineGate(st, d.id) }));
        return sendJson(res, 200, { deviceLines: list });
      }

      if (method === 'POST' && pathname === '/api/devices') {
        const actor = requireAuth(req, 'devices:write');
        const body = await readJsonBody(req);
        const requestedDomain = String(body.careDomain || 'ICU_INFUSION_THERAPY').toUpperCase();
        if (!canAccessCareDomain(actor, requestedDomain)) {
          throw createHttpError(403, 'CARE_DOMAIN_FORBIDDEN', `Cannot create device line in care domain "${requestedDomain}"`);
        }
        const deviceLine = store.mutate((st) => {
          const created = createDeviceLineWithControls(st, body, actor);
          appendAudit(st, {
            action: 'DEVICE_LINE_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            careDomain: created.careDomain,
            resourceType: 'device_line',
            resourceId: created.id,
            summary: `Registered medical device line "${created.name}" (${created.fdaSubmissionId} / ${created.udiDi})`,
          });
          return created;
        });
        await broadcastAndNotify('device.created', { deviceLineId: deviceLine.id, fdaSubmissionId: deviceLine.fdaSubmissionId }, deviceLine.careDomain);
        return sendJson(res, 201, deviceLine);
      }

      const devGateMatch = pathname.match(/^\/api\/devices\/([^/]+)\/gate$/);
      if (method === 'GET' && devGateMatch) {
        const actor = requireAuth(req, 'devices:read');
        const dev = getDeviceLineScoped(decodeURIComponent(devGateMatch[1]), actor);
        return sendJson(res, 200, evaluateDeviceLineGate(store.getState(), dev.id));
      }

      const devCertifyMatch = pathname.match(/^\/api\/devices\/([^/]+)\/certify$/);
      if (method === 'POST' && devCertifyMatch) {
        const actor = requireAuth(req, 'devices:certify');
        const dev = getDeviceLineScoped(decodeURIComponent(devCertifyMatch[1]), actor);
        const body = await readJsonBody(req);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, ['FDA_524B_DEVICE_LINE_CERTIFIED']);
        const gate = evaluateDeviceLineGate(store.getState(), dev.id);
        if (gate.decision !== 'PASS') {
          throw createHttpError(
            409,
            'DEVICE_LINE_GATE_NOT_PASSED',
            `Cannot certify device line "${dev.id}": gate is ${gate.decision} (${gate.blockers.length} blocker(s))`
          );
        }
        const updated = store.mutate((st) => {
          const target = st.deviceLines.find((d) => d.id === dev.id);
          const cert = signCertificate(st, 'MSDL1', {
            deviceLineId: target.id,
            fdaSubmissionId: target.fdaSubmissionId,
            udiDi: target.udiDi,
            mds2DocId: target.mds2DocId,
            decision: 'PASS',
            esig,
          });
          target.certificationStatus = 'CERTIFIED';
          target.certificateToken = cert.token;
          target.certifiedAt = esig.signedAt;
          target.certifiedBy = actor.id;
          target.updatedAt = esig.signedAt;
          appendAudit(st, {
            action: 'DEVICE_LINE_CERTIFIED',
            actorId: actor.id,
            actorRole: actor.role,
            careDomain: target.careDomain,
            resourceType: 'device_line',
            resourceId: target.id,
            summary: `Certified FDA §524B / EU MDR readiness for "${target.name}" (MSDL1)`,
            details: { kid: cert.kid, signatureMeaning: esig.signatureMeaning },
          });
          return target;
        });
        await broadcastAndNotify('device.certified', { deviceLineId: updated.id, certificateToken: updated.certificateToken }, updated.careDomain);
        return sendJson(res, 200, updated);
      }

      const devDossierHtmlMatch = pathname.match(/^\/api\/devices\/([^/]+)\/dossier\.html$/);
      if (method === 'GET' && devDossierHtmlMatch) {
        const actor = requireAuth(req, 'exports:read');
        const dev = getDeviceLineScoped(decodeURIComponent(devDossierHtmlMatch[1]), actor);
        const html = exportDeviceLineDossierHtml(store.getState(), dev.id);
        applySecurityHeaders(res);
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(html);
        return;
      }

      const devDossierMatch = pathname.match(/^\/api\/devices\/([^/]+)\/dossier$/);
      if (method === 'GET' && devDossierMatch) {
        const actor = requireAuth(req, 'exports:read');
        const dev = getDeviceLineScoped(decodeURIComponent(devDossierMatch[1]), actor);
        return sendJson(res, 200, buildMedSecDossierBundle(store.getState(), dev.id));
      }

      const devByIdMatch = pathname.match(/^\/api\/devices\/([^/]+)$/);
      if (method === 'GET' && devByIdMatch) {
        const actor = requireAuth(req, 'devices:read');
        const dev = getDeviceLineScoped(decodeURIComponent(devByIdMatch[1]), actor);
        return sendJson(res, 200, { ...dev, gate: evaluateDeviceLineGate(store.getState(), dev.id) });
      }

      // Controls
      if (method === 'GET' && pathname === '/api/controls') {
        const actor = requireAuth(req, 'controls:read');
        const deviceLineId = urlObj.searchParams.get('deviceLineId');
        const st = store.getState();
        const allowedIds = new Set(
          (st.deviceLines || []).filter((d) => canAccessCareDomain(actor, d.careDomain)).map((d) => d.id)
        );
        const controls = (st.controls || []).filter(
          (c) => allowedIds.has(c.deviceLineId) && (!deviceLineId || c.deviceLineId === deviceLineId)
        );
        return sendJson(res, 200, { controls });
      }

      const ctrlPatchMatch = pathname.match(/^\/api\/controls\/([^/]+)$/);
      if (method === 'PATCH' && ctrlPatchMatch) {
        const actor = requireAuth(req, 'controls:write');
        const ctrlId = decodeURIComponent(ctrlPatchMatch[1]);
        const body = await readJsonBody(req);
        const st = store.getState();
        const existing = (st.controls || []).find((c) => c.id === ctrlId);
        if (!existing) throw createHttpError(404, 'CONTROL_NOT_FOUND', `Control "${ctrlId}" not found`);
        const dev = getDeviceLineScoped(existing.deviceLineId, actor);
        const status = String(body.status || existing.status).toUpperCase();
        if (!['OPEN', 'IN_PROGRESS', 'PASSED', 'FAILED'].includes(status)) {
          throw createHttpError(400, 'INVALID_CONTROL_STATUS', `Invalid control status "${status}"`);
        }
        const updated = store.mutate((s) => {
          const target = s.controls.find((c) => c.id === ctrlId);
          target.status = status;
          if (body.evidenceNote !== undefined) target.evidenceNote = String(body.evidenceNote);
          target.updatedBy = actor.id;
          target.updatedAt = new Date().toISOString();
          appendAudit(s, {
            action: 'CONTROL_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            careDomain: dev.careDomain,
            resourceType: 'control',
            resourceId: target.id,
            summary: `Updated control ${target.code} on ${dev.id} -> ${target.status}`,
          });
          return target;
        });
        return sendJson(res, 200, updated);
      }

      // Hospital IoMT Nodes
      if (method === 'GET' && pathname === '/api/iomt-nodes') {
        const actor = requireAuth(req, 'nodes:read');
        const deviceLineId = urlObj.searchParams.get('deviceLineId');
        const st = store.getState();
        const allowedIds = new Set(
          (st.deviceLines || []).filter((d) => canAccessCareDomain(actor, d.careDomain)).map((d) => d.id)
        );
        const nodes = (st.iomtNodes || [])
          .filter((n) => allowedIds.has(n.deviceLineId) && (!deviceLineId || n.deviceLineId === deviceLineId))
          .map((n) => ({ ...n, evaluation: evaluateIomtNode(n) }));
        return sendJson(res, 200, { iomtNodes: nodes });
      }

      if (method === 'POST' && pathname === '/api/iomt-nodes') {
        const actor = requireAuth(req, 'nodes:write');
        const body = await readJsonBody(req);
        const dev = getDeviceLineScoped(body.deviceLineId, actor);
        const rec = store.mutate((st) => {
          const node = {
            id: randomId('node'),
            deviceLineId: dev.id,
            name: String(body.name || 'Hospital IoMT Wireless Node').trim(),
            vlanSegment: String(body.vlanSegment || 'VLAN-IOMT-ISOLATED').trim(),
            dedicatedIomtVlanIsolated: Boolean(body.dedicatedIomtVlanIsolated),
            zeroDirectInternetRoute: Boolean(body.zeroDirectInternetRoute),
            tls13ClinicalTelemetry: Boolean(body.tls13ClinicalTelemetry),
            signedSecureBootEnabled: Boolean(body.signedSecureBootEnabled),
            zeroHardcodedCredentials: Boolean(body.zeroHardcodedCredentials),
            sbomSha256: String(body.sbomSha256 || '').trim(),
            approvalStatus: 'PENDING_APPROVAL',
            certificateToken: null,
            createdBy: actor.id,
            approvedBy: null,
            approvedAt: null,
            createdAt: new Date().toISOString(),
          };
          st.iomtNodes.push(node);
          appendAudit(st, {
            action: 'IOMT_NODE_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            careDomain: dev.careDomain,
            resourceType: 'iomt_node',
            resourceId: node.id,
            summary: `Registered Hospital IoMT node "${node.name}" on ${dev.id}`,
          });
          return node;
        });
        return sendJson(res, 201, { ...rec, evaluation: evaluateIomtNode(rec) });
      }

      const nodeApproveMatch = pathname.match(/^\/api\/iomt-nodes\/([^/]+)\/approve$/);
      if (method === 'POST' && nodeApproveMatch) {
        const actor = requireAuth(req, 'nodes:approve');
        const nodeId = decodeURIComponent(nodeApproveMatch[1]);
        const body = await readJsonBody(req);
        const st = store.getState();
        const existing = (st.iomtNodes || []).find((n) => n.id === nodeId);
        if (!existing) throw createHttpError(404, 'IOMT_NODE_NOT_FOUND', `IoMT node "${nodeId}" not found`);
        const dev = getDeviceLineScoped(existing.deviceLineId, actor);
        enforceDualControl(existing.createdBy, actor, `IoMT node "${existing.id}"`);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, ['IOMT_SEGMENTATION_NODE_APPROVED']);

        // Atomic candidate evaluation BEFORE mutating store
        const candidate = {
          ...existing,
          ...(body.vlanSegment !== undefined ? { vlanSegment: String(body.vlanSegment).trim() } : {}),
          ...(body.dedicatedIomtVlanIsolated !== undefined ? { dedicatedIomtVlanIsolated: Boolean(body.dedicatedIomtVlanIsolated) } : {}),
          ...(body.zeroDirectInternetRoute !== undefined ? { zeroDirectInternetRoute: Boolean(body.zeroDirectInternetRoute) } : {}),
          ...(body.tls13ClinicalTelemetry !== undefined ? { tls13ClinicalTelemetry: Boolean(body.tls13ClinicalTelemetry) } : {}),
          ...(body.signedSecureBootEnabled !== undefined ? { signedSecureBootEnabled: Boolean(body.signedSecureBootEnabled) } : {}),
          ...(body.zeroHardcodedCredentials !== undefined ? { zeroHardcodedCredentials: Boolean(body.zeroHardcodedCredentials) } : {}),
          ...(body.sbomSha256 !== undefined ? { sbomSha256: String(body.sbomSha256).trim() } : {}),
        };
        const ev = evaluateIomtNode(candidate);
        if (!ev.compliant) {
          throw createHttpError(
            409,
            'IOMT_NODE_NON_COMPLIANT',
            `IoMT node "${existing.id}" failed segmentation/hardening check: ${ev.issues.map((i) => i.code).join(', ')}`
          );
        }

        const updated = store.mutate((s) => {
          const target = s.iomtNodes.find((n) => n.id === nodeId);
          Object.assign(target, candidate);
          const cert = signCertificate(s, 'MSND1', {
            nodeId: target.id,
            deviceLineId: target.deviceLineId,
            vlanSegment: target.vlanSegment,
            sbomSha256: target.sbomSha256,
            esig,
          });
          target.approvalStatus = 'APPROVED';
          target.certificateToken = cert.token;
          target.approvedBy = actor.id;
          target.approvedAt = esig.signedAt;
          appendAudit(s, {
            action: 'IOMT_NODE_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            careDomain: dev.careDomain,
            resourceType: 'iomt_node',
            resourceId: target.id,
            summary: `Dual-control approved Hospital IoMT node "${target.name}" (MSND1)`,
          });
          return target;
        });
        await broadcastAndNotify('iomt_node.approved', { nodeId: updated.id, deviceLineId: updated.deviceLineId }, dev.careDomain);
        return sendJson(res, 200, { ...updated, evaluation: ev });
      }

      if (method === 'GET' && pathname === '/api/exports/iomt-nodes.csv') {
        requireAuth(req, 'exports:read');
        const deviceLineId = urlObj.searchParams.get('deviceLineId') || null;
        const buf = exportIomtNodesCsv(store.getState(), deviceLineId);
        applySecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="medsecforge-iomt-nodes.csv"',
        });
        res.end(buf);
        return;
      }

      // Premarket eSTAR SBOM & MDS2 Packages
      if (method === 'GET' && pathname === '/api/sbom-packages') {
        const actor = requireAuth(req, 'sboms:read');
        const deviceLineId = urlObj.searchParams.get('deviceLineId');
        const st = store.getState();
        const allowedIds = new Set(
          (st.deviceLines || []).filter((d) => canAccessCareDomain(actor, d.careDomain)).map((d) => d.id)
        );
        const sbomPackages = (st.sbomPackages || [])
          .filter((s) => allowedIds.has(s.deviceLineId) && (!deviceLineId || s.deviceLineId === deviceLineId))
          .map((s) => ({ ...s, evaluation: evaluateSbomEstarPackage(s) }));
        return sendJson(res, 200, { sbomPackages });
      }

      if (method === 'POST' && pathname === '/api/sbom-packages') {
        const actor = requireAuth(req, 'sboms:write');
        const body = await readJsonBody(req);
        const dev = getDeviceLineScoped(body.deviceLineId, actor);
        const rec = store.mutate((st) => {
          const pkg = {
            id: randomId('sbom'),
            deviceLineId: dev.id,
            title: String(body.title || 'FDA §524B eSTAR Cyber SBOM Package').trim(),
            sbomFormat: String(body.sbomFormat || 'CYCLONEDX_1_6').trim().toUpperCase(),
            componentCount: Math.max(1, Number(body.componentCount || 50)),
            mds2Current: Boolean(body.mds2Current),
            spdfThreatModelComplete: Boolean(body.spdfThreatModelComplete),
            zeroUnmitigatedCisaKev: Boolean(body.zeroUnmitigatedCisaKev),
            openCriticalCves: Number(body.openCriticalCves || 0),
            daysSincePenTest: Number(body.daysSincePenTest ?? 30),
            estarBundleSha256: String(body.estarBundleSha256 || '').trim(),
            approvalStatus: 'PENDING_APPROVAL',
            certificateToken: null,
            createdBy: actor.id,
            approvedBy: null,
            approvedAt: null,
            createdAt: new Date().toISOString(),
          };
          st.sbomPackages.unshift(pkg);
          appendAudit(st, {
            action: 'SBOM_PACKAGE_SUBMITTED',
            actorId: actor.id,
            actorRole: actor.role,
            careDomain: dev.careDomain,
            resourceType: 'sbom_package',
            resourceId: pkg.id,
            summary: `Submitted eSTAR SBOM package "${pkg.title}" (${pkg.sbomFormat})`,
          });
          return pkg;
        });
        return sendJson(res, 201, { ...rec, evaluation: evaluateSbomEstarPackage(rec) });
      }

      const sbomApproveMatch = pathname.match(/^\/api\/sbom-packages\/([^/]+)\/approve$/);
      if (method === 'POST' && sbomApproveMatch) {
        const actor = requireAuth(req, 'sboms:approve');
        const sbomId = decodeURIComponent(sbomApproveMatch[1]);
        const body = await readJsonBody(req);
        const st = store.getState();
        const existing = (st.sbomPackages || []).find((s) => s.id === sbomId);
        if (!existing) throw createHttpError(404, 'SBOM_PACKAGE_NOT_FOUND', `SBOM package "${sbomId}" not found`);
        const dev = getDeviceLineScoped(existing.deviceLineId, actor);
        enforceDualControl(existing.createdBy, actor, `SBOM package "${existing.id}"`);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, ['ESTAR_SBOM_MDS2_PACKAGE_APPROVED']);

        const candidate = {
          ...existing,
          ...(body.sbomFormat !== undefined ? { sbomFormat: String(body.sbomFormat).trim().toUpperCase() } : {}),
          ...(body.mds2Current !== undefined ? { mds2Current: Boolean(body.mds2Current) } : {}),
          ...(body.spdfThreatModelComplete !== undefined ? { spdfThreatModelComplete: Boolean(body.spdfThreatModelComplete) } : {}),
          ...(body.zeroUnmitigatedCisaKev !== undefined ? { zeroUnmitigatedCisaKev: Boolean(body.zeroUnmitigatedCisaKev) } : {}),
          ...(body.openCriticalCves !== undefined ? { openCriticalCves: Number(body.openCriticalCves) } : {}),
          ...(body.daysSincePenTest !== undefined ? { daysSincePenTest: Number(body.daysSincePenTest) } : {}),
          ...(body.estarBundleSha256 !== undefined ? { estarBundleSha256: String(body.estarBundleSha256).trim() } : {}),
        };
        const ev = evaluateSbomEstarPackage(candidate);
        if (!ev.compliant) {
          throw createHttpError(
            409,
            'SBOM_ESTAR_NON_COMPLIANT',
            `FDA §524B eSTAR SBOM package failed check: ${ev.issues.map((i) => i.code).join(', ')}`
          );
        }

        const updated = store.mutate((s) => {
          const target = s.sbomPackages.find((p) => p.id === sbomId);
          Object.assign(target, candidate);
          const cert = signCertificate(s, 'MSSB1', {
            sbomPackageId: target.id,
            deviceLineId: target.deviceLineId,
            sbomFormat: target.sbomFormat,
            estarBundleSha256: target.estarBundleSha256,
            esig,
          });
          target.approvalStatus = 'APPROVED';
          target.certificateToken = cert.token;
          target.approvedBy = actor.id;
          target.approvedAt = esig.signedAt;
          appendAudit(s, {
            action: 'SBOM_PACKAGE_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            careDomain: dev.careDomain,
            resourceType: 'sbom_package',
            resourceId: target.id,
            summary: `Dual-control approved FDA §524B eSTAR SBOM package "${target.title}" (MSSB1)`,
          });
          return target;
        });
        await broadcastAndNotify('sbom.approved', { sbomPackageId: updated.id, deviceLineId: updated.deviceLineId }, dev.careDomain);
        return sendJson(res, 200, { ...updated, evaluation: ev });
      }

      // TPLC Postmarket CISA KEV / Vulnerability Patch Advisories
      if (method === 'GET' && pathname === '/api/kev-patches') {
        const actor = requireAuth(req, 'patches:read');
        const deviceLineId = urlObj.searchParams.get('deviceLineId');
        const st = store.getState();
        const allowedIds = new Set(
          (st.deviceLines || []).filter((d) => canAccessCareDomain(actor, d.careDomain)).map((d) => d.id)
        );
        const kevPatches = (st.kevPatches || [])
          .filter((p) => allowedIds.has(p.deviceLineId) && (!deviceLineId || p.deviceLineId === deviceLineId))
          .map((p) => ({ ...p, evaluation: evaluateKevPatchAdvisory(p) }));
        return sendJson(res, 200, { kevPatches });
      }

      if (method === 'POST' && pathname === '/api/kev-patches') {
        const actor = requireAuth(req, 'patches:write');
        const body = await readJsonBody(req);
        const dev = getDeviceLineScoped(body.deviceLineId, actor);
        const rec = store.mutate((st) => {
          const patch = {
            id: randomId('kev'),
            deviceLineId: dev.id,
            cveId: String(body.cveId || 'CVE-2026-00001').trim().toUpperCase(),
            affectedComponent: String(body.affectedComponent || 'Medical Telemetry Stack').trim(),
            cvssScore: Number(body.cvssScore ?? 7.5),
            cisaKevListed: Boolean(body.cisaKevListed),
            uncontrolledPatientHarm: Boolean(body.uncontrolledPatientHarm),
            remediationDays: Number(body.remediationDays ?? 14),
            exploitabilityAssessed: Boolean(body.exploitabilityAssessed),
            compensatingControlPublished: Boolean(body.compensatingControlPublished),
            signedPatchVerified: Boolean(body.signedPatchVerified),
            patchArtifactSha256: String(body.patchArtifactSha256 || '').trim(),
            approvalStatus: 'PENDING_APPROVAL',
            certificateToken: null,
            createdBy: actor.id,
            approvedBy: null,
            approvedAt: null,
            createdAt: new Date().toISOString(),
          };
          st.kevPatches.unshift(patch);
          appendAudit(st, {
            action: 'KEV_PATCH_SUBMITTED',
            actorId: actor.id,
            actorRole: actor.role,
            careDomain: dev.careDomain,
            resourceType: 'kev_patch',
            resourceId: patch.id,
            summary: `Logged postmarket TPLC advisory ${patch.cveId} (KEV: ${patch.cisaKevListed})`,
          });
          return patch;
        });
        return sendJson(res, 201, { ...rec, evaluation: evaluateKevPatchAdvisory(rec) });
      }

      const kevApproveMatch = pathname.match(/^\/api\/kev-patches\/([^/]+)\/approve$/);
      if (method === 'POST' && kevApproveMatch) {
        const actor = requireAuth(req, 'patches:approve');
        const patchId = decodeURIComponent(kevApproveMatch[1]);
        const body = await readJsonBody(req);
        const st = store.getState();
        const existing = (st.kevPatches || []).find((p) => p.id === patchId);
        if (!existing) throw createHttpError(404, 'KEV_PATCH_NOT_FOUND', `KEV patch advisory "${patchId}" not found`);
        const dev = getDeviceLineScoped(existing.deviceLineId, actor);
        enforceDualControl(existing.createdBy, actor, `KEV patch "${existing.id}"`);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, ['TPLC_KEV_PATCH_ADVISORY_APPROVED']);

        const candidate = {
          ...existing,
          ...(body.remediationDays !== undefined ? { remediationDays: Number(body.remediationDays) } : {}),
          ...(body.exploitabilityAssessed !== undefined ? { exploitabilityAssessed: Boolean(body.exploitabilityAssessed) } : {}),
          ...(body.compensatingControlPublished !== undefined ? { compensatingControlPublished: Boolean(body.compensatingControlPublished) } : {}),
          ...(body.signedPatchVerified !== undefined ? { signedPatchVerified: Boolean(body.signedPatchVerified) } : {}),
          ...(body.patchArtifactSha256 !== undefined ? { patchArtifactSha256: String(body.patchArtifactSha256).trim() } : {}),
        };
        const ev = evaluateKevPatchAdvisory(candidate);
        if (ev.issues.some((i) => i.code === 'CISA_KEV_UNCONTROLLED_PATIENT_HARM')) {
          throw createHttpError(
            403,
            'CISA_KEV_UNCONTROLLED_PATIENT_HARM',
            `FDA §524B HARD BLOCK: Cannot approve unpatched CISA KEV "${candidate.cveId}" with uncontrolled patient harm`
          );
        }
        if (!ev.compliant) {
          throw createHttpError(
            409,
            'KEV_PATCH_NON_COMPLIANT',
            `Postmarket TPLC advisory failed check: ${ev.issues.map((i) => i.code).join(', ')}`
          );
        }

        const updated = store.mutate((s) => {
          const target = s.kevPatches.find((p) => p.id === patchId);
          Object.assign(target, candidate);
          const cert = signCertificate(s, 'MSKV1', {
            patchId: target.id,
            deviceLineId: target.deviceLineId,
            cveId: target.cveId,
            cisaKevListed: target.cisaKevListed,
            patchArtifactSha256: target.patchArtifactSha256,
            esig,
          });
          target.approvalStatus = 'APPROVED';
          target.certificateToken = cert.token;
          target.approvedBy = actor.id;
          target.approvedAt = esig.signedAt;
          appendAudit(s, {
            action: 'KEV_PATCH_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            careDomain: dev.careDomain,
            resourceType: 'kev_patch',
            resourceId: target.id,
            summary: `Dual-control approved TPLC patch advisory ${target.cveId} (MSKV1)`,
          });
          return target;
        });
        await broadcastAndNotify('kev_patch.approved', { patchId: updated.id, cveId: updated.cveId }, dev.careDomain);
        return sendJson(res, 200, { ...updated, evaluation: ev });
      }

      // Incidents (24h H-ISAC + 5-Day FDA 21 CFR 803.53 MDR + 30-Day MedWatch 3500A)
      if (method === 'GET' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:read');
        const deviceLineId = urlObj.searchParams.get('deviceLineId');
        const st = store.getState();
        const allowedIds = new Set(
          (st.deviceLines || []).filter((d) => canAccessCareDomain(actor, d.careDomain)).map((d) => d.id)
        );
        const incidents = (st.incidents || [])
          .filter((i) => allowedIds.has(i.deviceLineId) && (!deviceLineId || i.deviceLineId === deviceLineId))
          .map((i) => ({ ...i, clocks: computeMedWatchClocks(i) }));
        return sendJson(res, 200, { incidents });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:write');
        const body = await readJsonBody(req);
        const dev = getDeviceLineScoped(body.deviceLineId, actor);
        const rec = store.mutate((st) => {
          const now = new Date().toISOString();
          const inc = {
            id: randomId('inc'),
            deviceLineId: dev.id,
            category: String(body.category || 'IOMT_RANSOMWARE_OR_TELEMETRY_EXPLOIT').trim(),
            severity: String(body.severity || 'CRITICAL').toUpperCase(),
            title: String(body.title || 'Connected Medical Device Cyber Incident').trim(),
            remedialActionRequired: Boolean(body.remedialActionRequired),
            clinicalContainmentVerified: Boolean(body.clinicalContainmentVerified),
            detectedAt: body.detectedAt || now,
            hisacNotifiedAt: body.hisacNotifiedAt || null,
            fda5DayMdrFiledAt: body.fda5DayMdrFiledAt || null,
            fda30DayMedWatchAt: body.fda30DayMedWatchAt || null,
            status: 'OPEN',
            certificateToken: null,
            createdBy: actor.id,
            closedBy: null,
            closedAt: null,
            createdAt: now,
          };
          st.incidents.unshift(inc);
          appendAudit(st, {
            action: 'MEDWATCH_INCIDENT_OPENED',
            actorId: actor.id,
            actorRole: actor.role,
            careDomain: dev.careDomain,
            resourceType: 'incident',
            resourceId: inc.id,
            summary: `Opened ${inc.severity} clinical cyber incident "${inc.title}" on ${dev.id}`,
          });
          return inc;
        });
        await broadcastAndNotify('incident.opened', { incidentId: rec.id, deviceLineId: dev.id, severity: rec.severity }, dev.careDomain);
        return sendJson(res, 201, { ...rec, clocks: computeMedWatchClocks(rec) });
      }

      const incCloseMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/);
      if (method === 'POST' && incCloseMatch) {
        const actor = requireAuth(req, 'incidents:close');
        const incId = decodeURIComponent(incCloseMatch[1]);
        const body = await readJsonBody(req);
        const st = store.getState();
        const existing = (st.incidents || []).find((i) => i.id === incId);
        if (!existing) throw createHttpError(404, 'INCIDENT_NOT_FOUND', `Incident "${incId}" not found`);
        const dev = getDeviceLineScoped(existing.deviceLineId, actor);
        enforceDualControl(existing.createdBy, actor, `incident "${existing.id}"`);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, ['MEDWATCH_HISAC_INCIDENT_CLOSED']);

        const now = esig.signedAt;
        const candidate = {
          ...existing,
          clinicalContainmentVerified:
            body.clinicalContainmentVerified !== undefined
              ? Boolean(body.clinicalContainmentVerified)
              : existing.clinicalContainmentVerified,
          hisacNotifiedAt: body.hisacNotifiedAt || existing.hisacNotifiedAt || now,
          fda5DayMdrFiledAt:
            body.fda5DayMdrFiledAt ||
            existing.fda5DayMdrFiledAt ||
            (existing.remedialActionRequired || existing.severity === 'CRITICAL' ? now : null),
          fda30DayMedWatchAt: body.fda30DayMedWatchAt || existing.fda30DayMedWatchAt || now,
        };
        if (!candidate.clinicalContainmentVerified) {
          throw createHttpError(409, 'CLINICAL_CONTAINMENT_REQUIRED', 'Cannot close incident before clinical containment is verified');
        }

        const updated = store.mutate((s) => {
          const target = s.incidents.find((i) => i.id === incId);
          Object.assign(target, candidate);
          const cert = signCertificate(s, 'MSIN1', {
            incidentId: target.id,
            deviceLineId: target.deviceLineId,
            severity: target.severity,
            hisacNotifiedAt: target.hisacNotifiedAt,
            fda30DayMedWatchAt: target.fda30DayMedWatchAt,
            esig,
          });
          target.status = 'CLOSED';
          target.certificateToken = cert.token;
          target.closedBy = actor.id;
          target.closedAt = now;
          appendAudit(s, {
            action: 'MEDWATCH_INCIDENT_CLOSED',
            actorId: actor.id,
            actorRole: actor.role,
            careDomain: dev.careDomain,
            resourceType: 'incident',
            resourceId: target.id,
            summary: `Closed clinical cyber incident "${target.title}" with FDA MedWatch / H-ISAC certificate (MSIN1)`,
          });
          return target;
        });
        await broadcastAndNotify('incident.closed', { incidentId: updated.id, deviceLineId: dev.id }, dev.careDomain);
        return sendJson(res, 200, { ...updated, clocks: computeMedWatchClocks(updated) });
      }

      const incPatchMatch = pathname.match(/^\/api\/incidents\/([^/]+)$/);
      if (method === 'PATCH' && incPatchMatch) {
        const actor = requireAuth(req, 'incidents:write');
        const incId = decodeURIComponent(incPatchMatch[1]);
        const body = await readJsonBody(req);
        const st = store.getState();
        const existing = (st.incidents || []).find((i) => i.id === incId);
        if (!existing) throw createHttpError(404, 'INCIDENT_NOT_FOUND', `Incident "${incId}" not found`);
        const dev = getDeviceLineScoped(existing.deviceLineId, actor);
        const updated = store.mutate((s) => {
          const target = s.incidents.find((i) => i.id === incId);
          if (body.clinicalContainmentVerified !== undefined) {
            target.clinicalContainmentVerified = Boolean(body.clinicalContainmentVerified);
          }
          if (body.hisacNotifiedAt !== undefined) target.hisacNotifiedAt = body.hisacNotifiedAt;
          if (body.fda5DayMdrFiledAt !== undefined) target.fda5DayMdrFiledAt = body.fda5DayMdrFiledAt;
          if (body.fda30DayMedWatchAt !== undefined) target.fda30DayMedWatchAt = body.fda30DayMedWatchAt;
          appendAudit(s, {
            action: 'MEDWATCH_INCIDENT_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            careDomain: dev.careDomain,
            resourceType: 'incident',
            resourceId: target.id,
            summary: `Updated clinical cyber incident "${target.title}"`,
          });
          return target;
        });
        return sendJson(res, 200, { ...updated, clocks: computeMedWatchClocks(updated) });
      }

      if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
        requireAuth(req, 'exports:read');
        const deviceLineId = urlObj.searchParams.get('deviceLineId') || null;
        const buf = exportIncidentsCsv(store.getState(), deviceLineId);
        applySecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="medsecforge-incidents.csv"',
        });
        res.end(buf);
        return;
      }

      // SOUP / Component Vendors
      if (method === 'GET' && pathname === '/api/vendors') {
        const actor = requireAuth(req, 'vendors:read');
        const st = store.getState();
        const allowedIds = new Set(
          (st.deviceLines || []).filter((d) => canAccessCareDomain(actor, d.careDomain)).map((d) => d.id)
        );
        const vendors = (st.soupVendors || []).filter(
          (v) => v.deviceLineId === 'DEVICE_ALL' || allowedIds.has(v.deviceLineId)
        );
        return sendJson(res, 200, { vendors });
      }

      if (method === 'POST' && pathname === '/api/vendors') {
        const actor = requireAuth(req, 'vendors:write');
        const body = await readJsonBody(req);
        const dev = getDeviceLineScoped(body.deviceLineId, actor);
        const mds2Check = validateMds2DocId(body.mds2DocId || 'MDS2-2026-SOUPVND-0001');
        if (!mds2Check.valid) throw createHttpError(400, 'INVALID_MDS2_DOC_ID', mds2Check.reason);
        const created = store.mutate((st) => {
          const rec = {
            id: randomId('vnd'),
            deviceLineId: dev.id,
            vendorName: String(body.vendorName || 'SOUP Component Supplier').trim(),
            componentCategory: String(body.componentCategory || 'EMBEDDED_STACK_SOUP').trim(),
            mds2DocId: mds2Check.normalized,
            sbomFlowDownVerified: Boolean(body.sbomFlowDownVerified),
            cvdSlaHours: Math.max(1, Number(body.cvdSlaHours || 24)),
            approvalStatus: 'PENDING_APPROVAL',
            certificateToken: null,
            createdBy: actor.id,
            approvedBy: null,
            approvedAt: null,
            createdAt: new Date().toISOString(),
          };
          st.soupVendors.push(rec);
          appendAudit(st, {
            action: 'SOUP_VENDOR_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            careDomain: dev.careDomain,
            resourceType: 'soup_vendor',
            resourceId: rec.id,
            summary: `Registered SOUP vendor "${rec.vendorName}" (${rec.mds2DocId})`,
          });
          return rec;
        });
        return sendJson(res, 201, created);
      }

      const vendorApproveMatch = pathname.match(/^\/api\/vendors\/([^/]+)\/approve$/);
      if (method === 'POST' && vendorApproveMatch) {
        const actor = requireAuth(req, 'vendors:approve');
        const vendorId = decodeURIComponent(vendorApproveMatch[1]);
        const body = await readJsonBody(req);
        const st = store.getState();
        const existing = (st.soupVendors || []).find((v) => v.id === vendorId);
        if (!existing) throw createHttpError(404, 'VENDOR_NOT_FOUND', `SOUP vendor "${vendorId}" not found`);
        const dev = existing.deviceLineId === 'DEVICE_ALL' ? { careDomain: 'ALL' } : getDeviceLineScoped(existing.deviceLineId, actor);
        enforceDualControl(existing.createdBy, actor, `SOUP vendor "${existing.id}"`);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, ['SOUP_COMPONENT_VENDOR_APPROVED']);

        const sbomFlowDownVerified =
          body.sbomFlowDownVerified !== undefined ? Boolean(body.sbomFlowDownVerified) : existing.sbomFlowDownVerified;
        if (!sbomFlowDownVerified) {
          throw createHttpError(409, 'SOUP_SBOM_FLOWDOWN_MISSING', 'Cannot approve SOUP vendor without verified SBOM/CVD flow-down');
        }

        const updated = store.mutate((s) => {
          const target = s.soupVendors.find((v) => v.id === vendorId);
          target.sbomFlowDownVerified = true;
          const cert = signCertificate(s, 'MSSP1', {
            vendorId: target.id,
            deviceLineId: target.deviceLineId,
            vendorName: target.vendorName,
            mds2DocId: target.mds2DocId,
            esig,
          });
          target.approvalStatus = 'APPROVED';
          target.certificateToken = cert.token;
          target.approvedBy = actor.id;
          target.approvedAt = esig.signedAt;
          appendAudit(s, {
            action: 'SOUP_VENDOR_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            careDomain: dev.careDomain,
            resourceType: 'soup_vendor',
            resourceId: target.id,
            summary: `Dual-control approved SOUP vendor "${target.vendorName}" (MSSP1)`,
          });
          return target;
        });
        return sendJson(res, 200, updated);
      }

      // Compensating Control Waivers (Statutory Non-Waivable Guard!)
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:read');
        const st = store.getState();
        const allowedIds = new Set(
          (st.deviceLines || []).filter((d) => canAccessCareDomain(actor, d.careDomain)).map((d) => d.id)
        );
        return sendJson(res, 200, { waivers: (st.waivers || []).filter((w) => allowedIds.has(w.deviceLineId)) });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:write');
        const body = await readJsonBody(req);
        const dev = getDeviceLineScoped(body.deviceLineId, actor);
        const controlCode = String(body.controlCode || '').trim().toUpperCase();
        if (NON_WAIVABLE_CONTROLS.has(controlCode)) {
          throw createHttpError(
            403,
            'STATUTORY_NON_WAIVABLE',
            `Control "${controlCode}" is a non-waivable FDA §524B / 21 CFR Part 803 statutory obligation`
          );
        }
        const days = Math.min(90, Math.max(1, Number(body.durationDays || 30)));
        const created = store.mutate((st) => {
          const w = {
            id: randomId('wav'),
            deviceLineId: dev.id,
            controlCode,
            compensatingControl: String(body.compensatingControl || 'Hospital NAC isolation + continuous clinical monitoring').trim(),
            expiresAt: body.expiresAt || new Date(Date.now() + days * 24 * 3600 * 1000).toISOString(),
            status: 'PENDING_APPROVAL',
            certificateToken: null,
            createdBy: actor.id,
            approvedBy: null,
            approvedAt: null,
            createdAt: new Date().toISOString(),
          };
          st.waivers.unshift(w);
          appendAudit(st, {
            action: 'WAIVER_REQUESTED',
            actorId: actor.id,
            actorRole: actor.role,
            careDomain: dev.careDomain,
            resourceType: 'waiver',
            resourceId: w.id,
            summary: `Requested compensating waiver for ${w.controlCode} on ${dev.id}`,
          });
          return w;
        });
        return sendJson(res, 201, created);
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        const actor = requireAuth(req, 'waivers:approve');
        const waiverId = decodeURIComponent(waiverApproveMatch[1]);
        const body = await readJsonBody(req);
        const st = store.getState();
        const existing = (st.waivers || []).find((w) => w.id === waiverId);
        if (!existing) throw createHttpError(404, 'WAIVER_NOT_FOUND', `Waiver "${waiverId}" not found`);
        const dev = getDeviceLineScoped(existing.deviceLineId, actor);
        if (NON_WAIVABLE_CONTROLS.has(existing.controlCode)) {
          throw createHttpError(403, 'STATUTORY_NON_WAIVABLE', `Control "${existing.controlCode}" cannot be waived`);
        }
        enforceDualControl(existing.createdBy, actor, `waiver "${existing.id}"`);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, ['CLINICAL_COMPENSATING_WAIVER_APPROVED']);

        const updated = store.mutate((s) => {
          const target = s.waivers.find((w) => w.id === waiverId);
          const cert = signCertificate(s, 'MSWA1', {
            waiverId: target.id,
            deviceLineId: target.deviceLineId,
            controlCode: target.controlCode,
            expiresAt: target.expiresAt,
            esig,
          });
          target.status = 'APPROVED';
          target.certificateToken = cert.token;
          target.approvedBy = actor.id;
          target.approvedAt = esig.signedAt;
          appendAudit(s, {
            action: 'WAIVER_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            careDomain: dev.careDomain,
            resourceType: 'waiver',
            resourceId: target.id,
            summary: `Dual-control approved compensating waiver ${target.controlCode} (MSWA1)`,
          });
          return target;
        });
        return sendJson(res, 200, updated);
      }

      // Governance Clinical Deployment Freeze / Kill-Switch
      if (method === 'GET' && pathname === '/api/governance/freezes') {
        requireAuth(req, 'overview:read');
        return sendJson(res, 200, { freezes: store.getState().freezes || {} });
      }

      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, 'governance:freeze');
        const body = await readJsonBody(req);
        const scope = String(body.scope || 'ALL').toUpperCase();
        if (scope !== 'ALL' && !CARE_DOMAINS.has(scope)) {
          throw createHttpError(400, 'INVALID_CARE_DOMAIN', `Invalid freeze scope "${scope}"`);
        }
        const freezeRec = store.mutate((st) => {
          const rec = {
            scope,
            active: true,
            reason: String(body.reason || 'Emergency FDA / CISA KEV Clinical Deployment Hold').trim(),
            activatedBy: actor.id,
            activatedAt: new Date().toISOString(),
          };
          st.freezes[scope] = rec;
          appendAudit(st, {
            action: 'CLINICAL_FREEZE_ACTIVATED',
            actorId: actor.id,
            actorRole: actor.role,
            careDomain: scope,
            resourceType: 'freeze',
            resourceId: scope,
            summary: `Activated clinical deployment freeze (${scope}): ${rec.reason}`,
          });
          return rec;
        });
        await broadcastAndNotify('governance.freeze', freezeRec, scope);
        return sendJson(res, 200, freezeRec);
      }

      if (method === 'POST' && pathname === '/api/governance/unfreeze') {
        const actor = requireAuth(req, 'governance:freeze');
        const body = await readJsonBody(req);
        const scope = String(body.scope || 'ALL').toUpperCase();
        const rec = store.mutate((st) => {
          if (st.freezes[scope]) {
            st.freezes[scope].active = false;
            st.freezes[scope].liftedBy = actor.id;
            st.freezes[scope].liftedAt = new Date().toISOString();
          }
          appendAudit(st, {
            action: 'CLINICAL_FREEZE_LIFTED',
            actorId: actor.id,
            actorRole: actor.role,
            careDomain: scope,
            resourceType: 'freeze',
            resourceId: scope,
            summary: `Lifted clinical deployment freeze (${scope})`,
          });
          return st.freezes[scope] || { scope, active: false };
        });
        await broadcastAndNotify('governance.unfreeze', rec, scope);
        return sendJson(res, 200, rec);
      }

      // Continuous Clinical Cyber Radar Sweep (MSRD1)
      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, 'radar:run');
        const run = store.mutate((st) => {
          const overview = buildMedSecOverview(st, { careDomain: 'ALL' });
          const findings = [];
          for (const d of overview.deviceLines) {
            for (const b of d.gate.blockers) {
              findings.push({ deviceLineId: d.id, deviceLineName: d.name, ...b });
            }
          }
          const runId = randomId('rdr');
          const executedAt = new Date().toISOString();
          const cert = signCertificate(st, 'MSRD1', {
            runId,
            totalDeviceLines: overview.totalDeviceLines,
            deviceLinesPassed: overview.deviceLinesPassed,
            deviceLinesBlocked: overview.deviceLinesBlocked,
            findingsCount: findings.length,
            executedBy: actor.id,
            executedAt,
          });
          const record = {
            id: runId,
            executedBy: actor.id,
            executedAt,
            totalDeviceLines: overview.totalDeviceLines,
            deviceLinesPassed: overview.deviceLinesPassed,
            deviceLinesBlocked: overview.deviceLinesBlocked,
            findingsCount: findings.length,
            findings,
            certificateToken: cert.token,
          };
          st.radarRuns.unshift(record);
          st.radarRuns = st.radarRuns.slice(0, 50);
          appendAudit(st, {
            action: 'CLINICAL_RADAR_EXECUTED',
            actorId: actor.id,
            actorRole: actor.role,
            resourceType: 'radar',
            resourceId: runId,
            summary: `Executed FDA §524B / IoMT Radar sweep (${overview.deviceLinesPassed}/${overview.totalDeviceLines} cleared, ${findings.length} findings)`,
          });
          return record;
        });
        await broadcastAndNotify('radar.completed', { runId: run.id, findingsCount: run.findingsCount });
        return sendJson(res, 200, run);
      }

      // 10-Year AES-256-GCM AAD Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:read');
        const st = store.getState();
        const records = ((st.vault && st.vault.records) || [])
          .filter((r) => canAccessCareDomain(actor, r.careDomain))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, { activeKekId: st.vault && st.vault.activeKekId, records });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:write');
        const body = await readJsonBody(req);
        if (body.deviceLineId && body.deviceLineId !== 'global') {
          getDeviceLineScoped(body.deviceLineId, actor);
        }
        const meta = store.mutate((st) => {
          const m = storeVaultDocument(st, body, actor);
          appendAudit(st, {
            action: 'VAULT_DOCUMENT_STORED',
            actorId: actor.id,
            actorRole: actor.role,
            careDomain: m.careDomain,
            resourceType: 'vault',
            resourceId: m.id,
            summary: `Encrypted "${m.title}" into 10-yr FDA §524B / EU MDR vault`,
          });
          return m;
        });
        return sendJson(res, 201, meta);
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, 'vault:rotate');
        const rotated = store.mutate((st) => {
          const r = rotateVaultKek(st, actor);
          appendAudit(st, {
            action: 'VAULT_KEK_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            resourceType: 'vault',
            resourceId: r.newKekId,
            summary: `Rotated vault KEK ${r.oldKekId} -> ${r.newKekId} (${r.rewrapped} DEKs rewrapped)`,
          });
          return r;
        });
        return sendJson(res, 200, rotated);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        const actor = requireAuth(req, 'vault:decrypt');
        const recId = decodeURIComponent(vaultDecryptMatch[1]);
        const plain = decryptVaultDocument(store.getState(), recId);
        store.mutate((st) => {
          appendAudit(st, {
            action: 'VAULT_DOCUMENT_DECRYPTED',
            actorId: actor.id,
            actorRole: actor.role,
            careDomain: plain.careDomain,
            resourceType: 'vault',
            resourceId: recId,
            summary: `Decrypted FDA §524B vault artifact "${plain.title}"`,
          });
        });
        return sendJson(res, 200, plain);
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, 'vault:hold');
        const recId = decodeURIComponent(vaultHoldMatch[1]);
        const body = await readJsonBody(req);
        const meta = store.mutate((st) => {
          const m = setVaultLegalHold(st, recId, body.legalHold !== false, body.reason);
          appendAudit(st, {
            action: 'VAULT_LEGAL_HOLD_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            resourceType: 'vault',
            resourceId: recId,
            summary: `Set vault legalHold=${m.legalHold} on ${recId}`,
          });
          return m;
        });
        return sendJson(res, 200, meta);
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, 'vault:shred');
        const recId = decodeURIComponent(vaultShredMatch[1]);
        const body = await readJsonBody(req);
        const meta = store.mutate((st) => {
          const m = shredVaultDocument(st, recId, { overrideRetention: Boolean(body.overrideRetention) });
          appendAudit(st, {
            action: 'VAULT_DOCUMENT_SHREDDED',
            actorId: actor.id,
            actorRole: actor.role,
            resourceType: 'vault',
            resourceId: recId,
            summary: `Cryptographically shredded vault record ${recId}`,
          });
          return m;
        });
        return sendJson(res, 200, meta);
      }

      // External Portal Invites Admin
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requireAuth(req, 'portal:admin');
        const invites = (store.getState().portalInvites || []).map((i) => ({
          id: i.id,
          deviceLineId: i.deviceLineId,
          audience: i.audience,
          recipientName: i.recipientName,
          status: i.status,
          expiresAt: i.expiresAt,
          createdBy: i.createdBy,
          createdAt: i.createdAt,
        }));
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        const dev = getDeviceLineScoped(body.deviceLineId, actor);
        const audience = String(body.audience || 'FDA_CDRH_REVIEWER').toUpperCase();
        if (!['FDA_CDRH_REVIEWER', 'HOSPITAL_CISO_HDO', 'NOTIFIED_BODY_AUDITOR', 'SOUP_COMPONENT_VENDOR'].includes(audience)) {
          throw createHttpError(400, 'INVALID_PORTAL_AUDIENCE', `Unsupported portal audience "${audience}"`);
        }
        const pin = String(body.pin || String(100000 + Math.floor(Math.random() * 899999)));
        const ttlHours = Math.max(1, Number(body.ttlHours || 72));
        const invite = store.mutate((st) => {
          const rec = {
            id: randomId('pinv'),
            deviceLineId: dev.id,
            audience,
            recipientName: String(body.recipientName || 'FDA CDRH Cybersecurity Reviewer').trim(),
            pinHash: hashSecretPin(pin),
            status: 'ACTIVE',
            expiresAt: new Date(Date.now() + ttlHours * 3600 * 1000).toISOString(),
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.portalInvites.unshift(rec);
          appendAudit(st, {
            action: 'PORTAL_INVITE_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            careDomain: dev.careDomain,
            resourceType: 'portal_invite',
            resourceId: rec.id,
            summary: `Issued zero-leakage ${audience} portal invite for ${dev.id}`,
          });
          return rec;
        });
        return sendJson(res, 201, {
          id: invite.id,
          deviceLineId: invite.deviceLineId,
          audience: invite.audience,
          recipientName: invite.recipientName,
          pin,
          expiresAt: invite.expiresAt,
          portalUrl: `/portal?inviteId=${encodeURIComponent(invite.id)}`,
        });
      }

      const inviteRevokeMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && inviteRevokeMatch) {
        const actor = requireAuth(req, 'portal:admin');
        const inviteId = decodeURIComponent(inviteRevokeMatch[1]);
        const updated = store.mutate((st) => {
          const target = (st.portalInvites || []).find((i) => i.id === inviteId);
          if (!target) throw createHttpError(404, 'INVITE_NOT_FOUND', `Invite "${inviteId}" not found`);
          target.status = 'REVOKED';
          target.revokedBy = actor.id;
          target.revokedAt = new Date().toISOString();
          appendAudit(st, {
            action: 'PORTAL_INVITE_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            resourceType: 'portal_invite',
            resourceId: target.id,
            summary: `Revoked external portal invite ${target.id}`,
          });
          return { id: target.id, status: target.status };
        });
        return sendJson(res, 200, updated);
      }

      if (method === 'POST' && pathname === '/api/portal/jti/revoke') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        if (!body.jti) throw createHttpError(400, 'MISSING_JTI', 'jti is required');
        store.mutate((st) => {
          if (!st.revokedJtis.includes(body.jti)) st.revokedJtis.push(body.jti);
          appendAudit(st, {
            action: 'PORTAL_JTI_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            resourceType: 'portal_jti',
            resourceId: body.jti,
            summary: `Revoked portal session JTI ${body.jti}`,
          });
        });
        return sendJson(res, 200, { revoked: true, jti: body.jti });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, 'webhooks:read');
        const st = store.getState();
        return sendJson(res, 200, {
          webhooks: (st.webhooks || []).map((w) => ({
            id: w.id,
            name: w.name,
            url: w.url,
            events: w.events,
            active: w.active,
            createdAt: w.createdAt,
            rotatedAt: w.rotatedAt || null,
          })),
          deliveries: (st.webhookDeliveries || []).slice(0, 50),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, 'webhooks:write');
        const body = await readJsonBody(req);
        const hook = store.mutate((st) => {
          const h = createWebhook(st, body, { allowLoopback: allowLoopbackWebhooks });
          appendAudit(st, {
            action: 'WEBHOOK_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            resourceType: 'webhook',
            resourceId: h.id,
            summary: `Registered webhook "${h.name}" -> ${h.url}`,
          });
          return h;
        });
        return sendJson(res, 201, hook);
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, 'webhooks:write');
        const whId = decodeURIComponent(whRotateMatch[1]);
        const hook = store.mutate((st) => {
          const h = rotateWebhookSecret(st, whId);
          appendAudit(st, {
            action: 'WEBHOOK_SECRET_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            resourceType: 'webhook',
            resourceId: h.id,
            summary: `Rotated dual-secret HMAC key for webhook ${h.id}`,
          });
          return h;
        });
        return sendJson(res, 200, hook);
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requireAuth(req, 'webhooks:write');
        const delId = decodeURIComponent(whReplayMatch[1]);
        const delivery = await replayDelivery(store.getState(), delId, { allowLoopback: allowLoopbackWebhooks });
        store.save();
        return sendJson(res, 200, delivery);
      }

      // Audit Chain & Key Rotation
      if (method === 'GET' && pathname === '/api/audit') {
        requireAuth(req, 'audit:read');
        const limit = Math.min(200, Math.max(1, Number(urlObj.searchParams.get('limit') || 100)));
        const log = store.getState().auditLog || [];
        return sendJson(res, 200, {
          verification: verifyAuditChain(log),
          entries: log.slice(-limit).reverse(),
        });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        requireAuth(req, 'audit:read');
        return sendJson(res, 200, verifyAuditChain(store.getState().auditLog || []));
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, 'keys:rotate');
        const nextKey = store.mutate((st) => {
          const k = rotateSigningKey(st, actor);
          appendAudit(st, {
            action: 'ED25519_SIGNING_KEY_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            resourceType: 'signing_key',
            resourceId: k.kid,
            summary: `Rotated Ed25519 certificate signing key to ${k.kid}`,
          });
          return k;
        });
        return sendJson(res, 200, {
          activeKid: nextKey.kid,
          jwks: getJwksDocument(store.getState()),
        });
      }

      return sendError(res, createHttpError(404, 'ROUTE_NOT_FOUND', `Route ${method} ${pathname} not found`));
    } catch (err) {
      sendError(res, err);
    }
  });

  function close() {
    sseHub.closeAll();
    return new Promise((resolve) => {
      if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
      server.close(() => resolve());
    });
  }

  return { server, store, sseHub, close, shutdown: close };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3124);
  const host = process.env.HOST || '127.0.0.1';
  const instance = createMedSecForgeServer();
  instance.server.listen(port, host, () => {
    console.log(`MedSecForge listening on http://${host}:${port}`);
  });
}

module.exports = { createMedSecForgeServer };
