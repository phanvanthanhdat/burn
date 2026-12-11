'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const {
  assertNoPrototypePollution,
  randomId,
  hashSecretPin,
  verifySecretPin,
  getJwksDocument,
  rotateSigningKey,
  signCertificate,
  signPortalToken,
  verifyPortalToken,
  verifyActorEsigReauth,
  appendAudit,
  verifyAuditChain,
  authenticateActor,
  hasPermission,
  canAccessTelcoRegion,
} = require('./security');
const {
  validateAsn,
  validatePlmnId,
  validateFccFrn,
  classifyTelcoNetworkScope,
  buildDefaultTelcoControls,
  evaluateNetworkNode,
  evaluateComplianceAudit,
  evaluateChangeOrPatchItem,
  evaluateTelcoIncident,
} = require('./telcosec-engine');
const {
  NON_WAIVABLE_CODES,
  evaluateNetworkGate,
  buildCarrierOverview,
  runCarrierRadar,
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
  buildTelcoDossierBundle,
  exportTelcoDossierHtml,
  exportNetworkNodesCsv,
  exportIncidentsCsv,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'"
  );
}

function sendJson(res, status, data) {
  setSecurityHeaders(res);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

function sendText(res, status, text, contentType = 'text/plain; charset=utf-8') {
  setSecurityHeaders(res);
  res.writeHead(status, { 'Content-Type': contentType });
  res.end(text);
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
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
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        const parsed = JSON.parse(raw);
        assertNoPrototypePollution(parsed);
        return resolve(parsed);
      } catch (err) {
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(err);
        const parseErr = new Error('Invalid JSON request body');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        return reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

function createTelcoSecForgeServer(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'telcosecforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  function requireAuth(req, permission) {
    const apiKey =
      req.headers['x-api-key'] ||
      (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
        ? req.headers.authorization.slice(7).trim()
        : '');
    const actor = authenticateActor(store.getState(), apiKey);
    if (!actor) {
      const err = new Error('Valid X-API-Key required');
      err.status = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    if (permission && !hasPermission(actor, permission)) {
      const err = new Error(`Role "${actor.role}" lacks permission "${permission}"`);
      err.status = 403;
      err.code = 'FORBIDDEN';
      throw err;
    }
    return actor;
  }

  function requireRegionAccess(actor, telcoRegion) {
    if (!canAccessTelcoRegion(actor, telcoRegion)) {
      const err = new Error(`Actor regionScope "${actor.regionScope}" cannot access "${telcoRegion}"`);
      err.status = 403;
      err.code = 'REGION_SCOPE_FORBIDDEN';
      throw err;
    }
  }

  function requireNotSelfApproval(actor, createdBy) {
    if (createdBy && actor && actor.id === createdBy) {
      const err = new Error('Separation of Duties violation: creator cannot self-approve this record');
      err.status = 409;
      err.code = 'SOD_VIOLATION';
      throw err;
    }
  }

  function getNetworkOrThrow(state, networkId) {
    const net = (state.networks || []).find((n) => n.id === networkId);
    if (!net) {
      const err = new Error(`Telecom network "${networkId}" not found`);
      err.status = 404;
      err.code = 'NETWORK_NOT_FOUND';
      throw err;
    }
    return net;
  }

  function requirePortalAuth(req) {
    const token =
      req.headers['x-portal-token'] ||
      (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
        ? req.headers.authorization.slice(7).trim()
        : '');
    const ver = verifyPortalToken(store.getState(), token);
    if (!ver.valid) {
      const err = new Error(`Invalid or revoked portal token: ${ver.reason}`);
      err.status = 401;
      err.code = 'PORTAL_UNAUTHORIZED';
      throw err;
    }
    return ver;
  }

  function serveStatic(res, relPath) {
    const safeRel = relPath === '/' ? 'index.html' : relPath === '/portal' ? 'portal.html' : relPath.replace(/^\/+/, '');
    const full = path.resolve(PUBLIC_DIR, safeRel);
    if (!full.startsWith(path.resolve(PUBLIC_DIR))) {
      return sendJson(res, 403, { error: 'Forbidden path', code: 'FORBIDDEN' });
    }
    if (!fs.existsSync(full) || fs.statSync(full).isDirectory()) {
      return sendJson(res, 404, { error: 'Static asset not found', code: 'NOT_FOUND' });
    }
    const ext = path.extname(full).toLowerCase();
    setSecurityHeaders(res);
    res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
    res.end(fs.readFileSync(full));
  }

  async function notifyEvent(eventName, payload, regionScope = 'ALL') {
    sseHub.broadcast(eventName, payload, regionScope);
    const deliveries = await emitWebhookEvent(store.getState(), eventName, payload, {
      allowLoopback: allowLoopbackWebhooks,
    });
    if (deliveries.length > 0) store.save();
    return deliveries;
  }

  async function handleRequest(req, res) {
    const parsedUrl = new URL(req.url, 'http://127.0.0.1');
    const pathname = parsedUrl.pathname;
    const method = req.method.toUpperCase();

    try {
      // Static Studio / Portal / Widget Assets
      if (
        method === 'GET' &&
        (pathname === '/' ||
          pathname === '/portal' ||
          pathname === '/index.html' ||
          pathname === '/portal.html' ||
          pathname === '/styles.css' ||
          pathname === '/app.js' ||
          pathname === '/portal.js' ||
          pathname === '/widget.js')
      ) {
        return serveStatic(res, pathname);
      }

      // Public Health
      if (method === 'GET' && pathname === '/health') {
        const st = store.getState();
        return sendJson(res, 200, {
          ok: true,
          product: 'TelcoSecForge',
          version: '1.0.0',
          standards: st.meta.standards,
          networksCount: (st.networks || []).length,
          timestamp: new Date().toISOString(),
        });
      }

      // Public JWKS Discovery
      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwksDocument(store.getState()));
      }

      // Zero-Leakage Public Posture Summary (used by widget.js)
      if (method === 'GET' && pathname === '/api/public/posture') {
        const ov = buildCarrierOverview(store.getState(), { regionScope: 'ALL' });
        return sendJson(res, 200, {
          product: 'TelcoSecForge',
          totalNetworks: ov.totalNetworks,
          networksPassed: ov.networksPassed,
          networksBlocked: ov.networksBlocked,
          networksFrozen: ov.networksFrozen,
          totalNetworkNodes: ov.totalNetworkNodes,
          generatedAt: ov.generatedAt,
        });
      }

      // Real-Time SSE Stream
      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, 'overview:read');
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, actor);
        return;
      }

      // Carrier Overview & Exact BigInt Exposure
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, 'overview:read');
        return sendJson(res, 200, buildCarrierOverview(store.getState(), actor));
      }

      // Telecom Networks List & Registration
      if (method === 'GET' && pathname === '/api/networks') {
        const actor = requireAuth(req, 'networks:read');
        const networks = (store.getState().networks || []).filter((n) =>
          canAccessTelcoRegion(actor, n.telcoRegion)
        );
        return sendJson(res, 200, { networks });
      }

      if (method === 'POST' && pathname === '/api/networks') {
        const actor = requireAuth(req, 'networks:write');
        const body = await readJsonBody(req);
        const asnVer = validateAsn(body.asn);
        if (!asnVer.valid) {
          return sendJson(res, 400, { error: asnVer.reason, code: 'INVALID_ASN' });
        }
        const plmnVer = validatePlmnId(body.plmnId);
        if (!plmnVer.valid) {
          return sendJson(res, 400, { error: plmnVer.reason, code: 'INVALID_PLMN_ID' });
        }
        const regVer = validateFccFrn(body.regulatorId);
        if (!regVer.valid) {
          return sendJson(res, 400, { error: regVer.reason, code: 'INVALID_REGULATOR_ID' });
        }
        const scope = classifyTelcoNetworkScope({
          ...body,
          telcoRegion: body.telcoRegion || plmnVer.suggestedRegion,
        });
        requireRegionAccess(actor, scope.telcoRegion);

        const created = store.mutate((st) => {
          const dup = (st.networks || []).find((n) => n.asn === asnVer.normalized);
          if (dup) {
            const err = new Error(`Telecom network with ASN "${asnVer.normalized}" already registered`);
            err.status = 409;
            err.code = 'DUPLICATE_ASN';
            throw err;
          }
          const net = {
            id: randomId('net'),
            name: String(body.name || 'Carrier 5G / Fiber Network').trim(),
            operatorName: String(body.operatorName || 'Telecommunications Operator').trim(),
            asn: asnVer.normalized,
            asnAllocation: asnVer.allocation,
            plmnId: plmnVer.normalized,
            plmnCountry: plmnVer.country,
            regulatorId: regVer.normalized,
            regulatorIdFormatted: regVer.formatted,
            ...scope,
            tsaStatementRef: String(body.tsaStatementRef || `TSA-NIS2-${new Date().getFullYear()}`).trim(),
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.networks.push(net);
          const controls = buildDefaultTelcoControls(net.id, net.telcoRegion, 'PENDING');
          st.controls.push(...controls);
          appendAudit(st, {
            action: 'NETWORK_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: net.telcoRegion,
            resourceType: 'network',
            resourceId: net.id,
            summary: `Registered telecom network ${net.name} (${net.asn} / PLMN ${net.plmnId})`,
            details: { tsaTier: net.tsaTier, regulatorId: net.regulatorIdFormatted },
          });
          return { network: net, controlsSeeded: controls.length };
        });

        await notifyEvent('network.registered', { networkId: created.network.id, asn: created.network.asn }, created.network.telcoRegion);
        return sendJson(res, 201, created);
      }

      // Network Gate Evaluation
      const gateMatch = pathname.match(/^\/api\/networks\/([^/]+)\/gate$/);
      if (method === 'GET' && gateMatch) {
        const actor = requireAuth(req, 'networks:read');
        const net = getNetworkOrThrow(store.getState(), decodeURIComponent(gateMatch[1]));
        requireRegionAccess(actor, net.telcoRegion);
        return sendJson(res, 200, evaluateNetworkGate(store.getState(), net.id));
      }

      // Network Dual-Control Readiness Certification (TSNW1)
      const certMatch = pathname.match(/^\/api\/networks\/([^/]+)\/certify$/);
      if (method === 'POST' && certMatch) {
        const actor = requireAuth(req, 'networks:certify');
        const body = await readJsonBody(req);
        const netId = decodeURIComponent(certMatch[1]);
        const net = getNetworkOrThrow(store.getState(), netId);
        requireRegionAccess(actor, net.telcoRegion);

        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning || 'TSA_NIS2_NETWORK_CERTIFIED', [
          'TSA_NIS2_NETWORK_CERTIFIED',
        ]);
        const gate = evaluateNetworkGate(store.getState(), netId);
        if (gate.decision !== 'PASS') {
          return sendJson(res, 409, {
            error: `Cannot certify telecom network while compliance gate is ${gate.decision}`,
            code: 'GATE_NOT_PASSED',
            gate,
          });
        }

        const result = store.mutate((st) => {
          const target = getNetworkOrThrow(st, netId);
          const payload = {
            type: 'TELCO_NETWORK_READINESS_CERTIFICATE',
            networkId: target.id,
            networkName: target.name,
            asn: target.asn,
            plmnId: target.plmnId,
            regulatorId: target.regulatorIdFormatted,
            tsaTier: target.tsaTier,
            hrvCoreSharePct: target.hrvCoreSharePct,
            hrvRanSharePct: target.hrvRanSharePct,
            rpkiRoaCoveragePct: target.rpkiRoaCoveragePct,
            controlScorePct: gate.controlScorePct,
            certifiedBy: esig,
          };
          const cert = signCertificate(st, 'TSNW1', payload);
          target.readinessCertificate = cert.token;
          target.certifiedAt = esig.signedAt;
          target.certifiedBy = actor.id;
          appendAudit(st, {
            action: 'NETWORK_CERTIFIED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: target.telcoRegion,
            resourceType: 'network',
            resourceId: target.id,
            summary: `Certified telecom network ${target.name} (${target.asn}) with Ed25519 TSNW1`,
            details: { kid: cert.kid },
          });
          return { network: target, certificate: cert.token, kid: cert.kid, esig };
        });

        await notifyEvent('network.certified', { networkId: netId, asn: net.asn, certificate: result.certificate }, net.telcoRegion);
        return sendJson(res, 200, result);
      }

      // Network Regulator Dossier (JSON & A4 HTML)
      const dossierMatch = pathname.match(/^\/api\/networks\/([^/]+)\/dossier$/);
      if (method === 'GET' && dossierMatch) {
        const actor = requireAuth(req, 'exports:read');
        const net = getNetworkOrThrow(store.getState(), decodeURIComponent(dossierMatch[1]));
        requireRegionAccess(actor, net.telcoRegion);
        return sendJson(res, 200, buildTelcoDossierBundle(store.getState(), net.id));
      }

      const dossierHtmlMatch = pathname.match(/^\/api\/networks\/([^/]+)\/dossier\.html$/);
      if (method === 'GET' && dossierHtmlMatch) {
        const actor = requireAuth(req, 'exports:read');
        const net = getNetworkOrThrow(store.getState(), decodeURIComponent(dossierHtmlMatch[1]));
        requireRegionAccess(actor, net.telcoRegion);
        const html = exportTelcoDossierHtml(store.getState(), net.id);
        return sendText(res, 200, html, 'text/html; charset=utf-8');
      }

      // Controls List & Update
      if (method === 'GET' && pathname === '/api/controls') {
        const actor = requireAuth(req, 'controls:read');
        const netFilter = parsedUrl.searchParams.get('networkId');
        const controls = (store.getState().controls || []).filter(
          (c) =>
            canAccessTelcoRegion(actor, c.telcoRegion) &&
            (!netFilter || c.networkId === netFilter)
        );
        return sendJson(res, 200, { controls });
      }

      const ctrlMatch = pathname.match(/^\/api\/controls\/([^/]+)$/);
      if (method === 'PATCH' && ctrlMatch) {
        const actor = requireAuth(req, 'controls:write');
        const body = await readJsonBody(req);
        const ctrlId = decodeURIComponent(ctrlMatch[1]);
        const updated = store.mutate((st) => {
          const ctrl = (st.controls || []).find((c) => c.id === ctrlId);
          if (!ctrl) {
            const err = new Error(`Control "${ctrlId}" not found`);
            err.status = 404;
            err.code = 'CONTROL_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, ctrl.telcoRegion);
          if (body.status) ctrl.status = String(body.status).toUpperCase();
          if (body.evidenceSummary !== undefined) ctrl.evidenceSummary = String(body.evidenceSummary);
          ctrl.updatedBy = actor.id;
          ctrl.updatedAt = new Date().toISOString();
          appendAudit(st, {
            action: 'CONTROL_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: ctrl.telcoRegion,
            resourceType: 'control',
            resourceId: ctrl.id,
            summary: `Updated control ${ctrl.code} to ${ctrl.status}`,
          });
          return ctrl;
        });
        return sendJson(res, 200, { control: updated });
      }

      // Network Nodes (5GC / BGP Border / SS7-Diameter-SEPP / RAN)
      if (method === 'GET' && pathname === '/api/network-nodes') {
        const actor = requireAuth(req, 'nodes:read');
        const netFilter = parsedUrl.searchParams.get('networkId');
        const nodes = (store.getState().networkNodes || [])
          .filter(
            (a) =>
              canAccessTelcoRegion(actor, a.telcoRegion) &&
              (!netFilter || a.networkId === netFilter)
          )
          .map((a) => ({ ...a, evaluation: evaluateNetworkNode(a) }));
        return sendJson(res, 200, { networkNodes: nodes });
      }

      if (method === 'POST' && pathname === '/api/network-nodes') {
        const actor = requireAuth(req, 'nodes:write');
        const body = await readJsonBody(req);
        const net = getNetworkOrThrow(store.getState(), body.networkId);
        requireRegionAccess(actor, net.telcoRegion);

        const created = store.mutate((st) => {
          const node = {
            id: randomId('node'),
            networkId: net.id,
            telcoRegion: net.telcoRegion,
            name: String(body.name || '5GC / BGP Border Network Element').trim(),
            networkPlane: String(body.networkPlane || 'CORE_5GC').toUpperCase(),
            vendorName: String(body.vendorName || 'Carrier Equipment Vendor').trim(),
            handlesBgpPeering: Boolean(body.handlesBgpPeering),
            handlesSs7Diameter5gSba: Boolean(body.handlesSs7Diameter5gSba),
            hrvVendorFlag: Boolean(body.hrvVendorFlag),
            managementPlaneIsolated: Boolean(body.managementPlaneIsolated),
            phishingResistantMfa: Boolean(body.phishingResistantMfa),
            rpkiRovDropInvalid: Boolean(body.rpkiRovDropInvalid),
            signalingFirewallActive: Boolean(body.signalingFirewallActive),
            tls13MtlsEnabled: Boolean(body.tls13MtlsEnabled),
            firmwareSha256: String(body.firmwareSha256 || '').trim(),
            approvalStatus: 'PENDING_CISO',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.networkNodes.push(node);
          appendAudit(st, {
            action: 'NETWORK_NODE_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: net.telcoRegion,
            resourceType: 'network_node',
            resourceId: node.id,
            summary: `Registered ${node.networkPlane} node "${node.name}"`,
          });
          return { ...node, evaluation: evaluateNetworkNode(node) };
        });
        return sendJson(res, 201, { networkNode: created });
      }

      const nodeApproveMatch = pathname.match(/^\/api\/network-nodes\/([^/]+)\/approve$/);
      if (method === 'POST' && nodeApproveMatch) {
        const actor = requireAuth(req, 'nodes:approve');
        const body = await readJsonBody(req);
        const nodeId = decodeURIComponent(nodeApproveMatch[1]);
        const esig = verifyActorEsigReauth(
          actor,
          body.esigPin,
          body.signatureMeaning || 'BGP_RPKI_SIGNALING_NODE_APPROVED',
          ['BGP_RPKI_SIGNALING_NODE_APPROVED']
        );

        const approved = store.mutate((st) => {
          const node = (st.networkNodes || []).find((a) => a.id === nodeId);
          if (!node) {
            const err = new Error(`Network node "${nodeId}" not found`);
            err.status = 404;
            err.code = 'NODE_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, node.telcoRegion);
          requireNotSelfApproval(actor, node.createdBy);

          const candidate = {
            ...node,
            hrvVendorFlag: body.hrvVendorFlag !== undefined ? Boolean(body.hrvVendorFlag) : node.hrvVendorFlag,
            managementPlaneIsolated:
              body.managementPlaneIsolated !== undefined
                ? Boolean(body.managementPlaneIsolated)
                : node.managementPlaneIsolated,
            phishingResistantMfa:
              body.phishingResistantMfa !== undefined
                ? Boolean(body.phishingResistantMfa)
                : node.phishingResistantMfa,
            rpkiRovDropInvalid:
              body.rpkiRovDropInvalid !== undefined
                ? Boolean(body.rpkiRovDropInvalid)
                : node.rpkiRovDropInvalid,
            signalingFirewallActive:
              body.signalingFirewallActive !== undefined
                ? Boolean(body.signalingFirewallActive)
                : node.signalingFirewallActive,
            tls13MtlsEnabled:
              body.tls13MtlsEnabled !== undefined ? Boolean(body.tls13MtlsEnabled) : node.tls13MtlsEnabled,
            firmwareSha256: body.firmwareSha256 !== undefined ? String(body.firmwareSha256) : node.firmwareSha256,
            approvalStatus: 'APPROVED',
          };

          const check = evaluateNetworkNode(candidate);
          if (!check.compliant) {
            const err = new Error(`Cannot approve non-compliant network node: ${check.blockers.join('; ')}`);
            err.status = 409;
            err.code = 'NODE_NOT_COMPLIANT';
            throw err;
          }

          node.hrvVendorFlag = candidate.hrvVendorFlag;
          node.managementPlaneIsolated = candidate.managementPlaneIsolated;
          node.phishingResistantMfa = candidate.phishingResistantMfa;
          node.rpkiRovDropInvalid = candidate.rpkiRovDropInvalid;
          node.signalingFirewallActive = candidate.signalingFirewallActive;
          node.tls13MtlsEnabled = candidate.tls13MtlsEnabled;
          node.firmwareSha256 = candidate.firmwareSha256;

          node.approvalStatus = 'APPROVED';
          node.approvedBy = actor.id;
          node.approvedAt = esig.signedAt;
          node.esig = esig;
          const cert = signCertificate(st, 'TSND1', {
            nodeId: node.id,
            networkId: node.networkId,
            networkPlane: node.networkPlane,
            firmwareSha256: node.firmwareSha256,
            approvedBy: esig,
          });
          node.certificate = cert.token;
          appendAudit(st, {
            action: 'NETWORK_NODE_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: node.telcoRegion,
            resourceType: 'network_node',
            resourceId: node.id,
            summary: `Dual-control approved node "${node.name}" with Ed25519 TSND1`,
            details: { kid: cert.kid },
          });
          return { networkNode: node, certificate: cert.token, kid: cert.kid };
        });

        await notifyEvent('node.approved', { nodeId, certificate: approved.certificate }, approved.networkNode.telcoRegion);
        return sendJson(res, 200, approved);
      }

      // Compliance Audits (UK TSA CoP / EU 5G HRV 35% Cap / BGP RPKI MANRS / SS7 Pen-Test)
      if (method === 'GET' && pathname === '/api/audits') {
        const actor = requireAuth(req, 'audits:read');
        const netFilter = parsedUrl.searchParams.get('networkId');
        const audits = (store.getState().complianceAudits || [])
          .filter(
            (r) =>
              canAccessTelcoRegion(actor, r.telcoRegion) &&
              (!netFilter || r.networkId === netFilter)
          )
          .map((r) => ({ ...r, evaluation: evaluateComplianceAudit(r) }));
        return sendJson(res, 200, { complianceAudits: audits });
      }

      if (method === 'POST' && pathname === '/api/audits') {
        const actor = requireAuth(req, 'audits:write');
        const body = await readJsonBody(req);
        const net = getNetworkOrThrow(store.getState(), body.networkId);
        requireRegionAccess(actor, net.telcoRegion);

        const created = store.mutate((st) => {
          const audit = {
            id: randomId('aud'),
            networkId: net.id,
            telcoRegion: net.telcoRegion,
            stage: String(body.stage || 'UK_TSA_COP_ANNUAL_AUDIT').toUpperCase(),
            title: String(body.title || 'UK TSA / EU 5G HRV Cap & MANRS Audit').trim(),
            hrvCoreSharePct: Number(body.hrvCoreSharePct || 0),
            hrvRanSharePct: Number(body.hrvRanSharePct || 0),
            rpkiRoaCoveragePct: Number(body.rpkiRoaCoveragePct || 0),
            ss7DiameterLeakRatePct: Number(body.ss7DiameterLeakRatePct || 0),
            logRetentionMonths: Number(body.logRetentionMonths || 13),
            unresolvedCriticalFindings: Number(body.unresolvedCriticalFindings || 0),
            minorObservationsCount: Number(body.minorObservationsCount || 0),
            emergencyCallingResilienceVerified: Boolean(body.emergencyCallingResilienceVerified),
            goldenConfigSha256: String(body.goldenConfigSha256 || '').trim(),
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.complianceAudits.push(audit);
          appendAudit(st, {
            action: 'COMPLIANCE_AUDIT_SUBMITTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: net.telcoRegion,
            resourceType: 'compliance_audit',
            resourceId: audit.id,
            summary: `Submitted ${audit.stage} audit "${audit.title}"`,
          });
          return { ...audit, evaluation: evaluateComplianceAudit(audit) };
        });
        return sendJson(res, 201, { complianceAudit: created });
      }

      const auditApproveMatch = pathname.match(/^\/api\/audits\/([^/]+)\/approve$/);
      if (method === 'POST' && auditApproveMatch) {
        const actor = requireAuth(req, 'audits:approve');
        const body = await readJsonBody(req);
        const auditId = decodeURIComponent(auditApproveMatch[1]);
        const esig = verifyActorEsigReauth(
          actor,
          body.esigPin,
          body.signatureMeaning || 'HRV_CAP_MANRS_AUDIT_APPROVED',
          ['HRV_CAP_MANRS_AUDIT_APPROVED']
        );

        const approved = store.mutate((st) => {
          const aud = (st.complianceAudits || []).find((r) => r.id === auditId);
          if (!aud) {
            const err = new Error(`Compliance audit "${auditId}" not found`);
            err.status = 404;
            err.code = 'AUDIT_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, aud.telcoRegion);
          requireNotSelfApproval(actor, aud.createdBy);

          const candidate = {
            ...aud,
            hrvCoreSharePct: body.hrvCoreSharePct !== undefined ? Number(body.hrvCoreSharePct) : aud.hrvCoreSharePct,
            hrvRanSharePct: body.hrvRanSharePct !== undefined ? Number(body.hrvRanSharePct) : aud.hrvRanSharePct,
            rpkiRoaCoveragePct:
              body.rpkiRoaCoveragePct !== undefined ? Number(body.rpkiRoaCoveragePct) : aud.rpkiRoaCoveragePct,
            ss7DiameterLeakRatePct:
              body.ss7DiameterLeakRatePct !== undefined
                ? Number(body.ss7DiameterLeakRatePct)
                : aud.ss7DiameterLeakRatePct,
            logRetentionMonths:
              body.logRetentionMonths !== undefined ? Number(body.logRetentionMonths) : aud.logRetentionMonths,
            unresolvedCriticalFindings:
              body.unresolvedCriticalFindings !== undefined
                ? Number(body.unresolvedCriticalFindings)
                : aud.unresolvedCriticalFindings,
            emergencyCallingResilienceVerified:
              body.emergencyCallingResilienceVerified !== undefined
                ? Boolean(body.emergencyCallingResilienceVerified)
                : aud.emergencyCallingResilienceVerified,
            goldenConfigSha256:
              body.goldenConfigSha256 !== undefined ? String(body.goldenConfigSha256) : aud.goldenConfigSha256,
            status: 'APPROVED',
          };

          const check = evaluateComplianceAudit(candidate);
          if (!check.ready) {
            const err = new Error(`Cannot approve audit with open compliance failures: ${check.blockers.join('; ')}`);
            err.status = 409;
            err.code = 'AUDIT_NOT_READY';
            throw err;
          }

          aud.hrvCoreSharePct = candidate.hrvCoreSharePct;
          aud.hrvRanSharePct = candidate.hrvRanSharePct;
          aud.rpkiRoaCoveragePct = candidate.rpkiRoaCoveragePct;
          aud.ss7DiameterLeakRatePct = candidate.ss7DiameterLeakRatePct;
          aud.logRetentionMonths = candidate.logRetentionMonths;
          aud.unresolvedCriticalFindings = candidate.unresolvedCriticalFindings;
          aud.emergencyCallingResilienceVerified = candidate.emergencyCallingResilienceVerified;
          aud.goldenConfigSha256 = candidate.goldenConfigSha256;

          aud.status = 'APPROVED';
          aud.approvedBy = actor.id;
          aud.approvedAt = esig.signedAt;
          aud.esig = esig;
          const cert = signCertificate(st, 'TSAU1', {
            auditId: aud.id,
            networkId: aud.networkId,
            stage: aud.stage,
            hrvCoreSharePct: aud.hrvCoreSharePct,
            hrvRanSharePct: aud.hrvRanSharePct,
            rpkiRoaCoveragePct: aud.rpkiRoaCoveragePct,
            approvedBy: esig,
          });
          aud.certificate = cert.token;

          // Update parent network telemetry metrics cleanly
          const net = (st.networks || []).find((n) => n.id === aud.networkId);
          if (net) {
            net.hrvCoreSharePct = aud.hrvCoreSharePct;
            net.hrvRanSharePct = aud.hrvRanSharePct;
            net.rpkiRoaCoveragePct = aud.rpkiRoaCoveragePct;
          }

          appendAudit(st, {
            action: 'COMPLIANCE_AUDIT_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: aud.telcoRegion,
            resourceType: 'compliance_audit',
            resourceId: aud.id,
            summary: `Dual-control approved ${aud.stage} audit with Ed25519 TSAU1`,
            details: { kid: cert.kid },
          });
          return { complianceAudit: aud, certificate: cert.token, kid: cert.kid };
        });

        await notifyEvent('audit.approved', { auditId, certificate: approved.certificate }, approved.complianceAudit.telcoRegion);
        return sendJson(res, 200, approved);
      }

      // Core/BGP Change Windows & 14-Day Edge / 30-Day Core CVE Patch SLAs
      if (method === 'GET' && pathname === '/api/change-patches') {
        const actor = requireAuth(req, 'changes:read');
        const netFilter = parsedUrl.searchParams.get('networkId');
        const items = (store.getState().changePatchItems || [])
          .filter(
            (m) =>
              canAccessTelcoRegion(actor, m.telcoRegion) &&
              (!netFilter || m.networkId === netFilter)
          )
          .map((m) => ({ ...m, evaluation: evaluateChangeOrPatchItem(m) }));
        return sendJson(res, 200, { changePatchItems: items });
      }

      if (method === 'POST' && pathname === '/api/change-patches') {
        const actor = requireAuth(req, 'changes:write');
        const body = await readJsonBody(req);
        const net = getNetworkOrThrow(store.getState(), body.networkId);
        requireRegionAccess(actor, net.telcoRegion);

        const created = store.mutate((st) => {
          const item = {
            id: randomId('chg'),
            networkId: net.id,
            telcoRegion: net.telcoRegion,
            kind: String(body.kind || 'BGP_CORE_CHANGE_WINDOW').toUpperCase(),
            title: String(body.title || 'Core BGP / CVE Remediation Record').trim(),
            vendorName: String(body.vendorName || '').trim(),
            cveId: String(body.cveId || '').trim(),
            severity: String(body.severity || 'CRITICAL').toUpperCase(),
            discoveredAt: body.discoveredAt || new Date().toISOString(),
            nocDirectorAuthorized: Boolean(body.nocDirectorAuthorized),
            changeTicketApproved: Boolean(body.changeTicketApproved),
            pawMfaRecorded: Boolean(body.pawMfaRecorded),
            noOffshoreUnauthorizedAdmin: Boolean(body.noOffshoreUnauthorizedAdmin),
            compensatingControls: String(body.compensatingControls || '').trim(),
            expiresAt: body.expiresAt || new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString(),
            status: 'OPEN',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.changePatchItems.push(item);
          appendAudit(st, {
            action: 'CHANGE_PATCH_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: net.telcoRegion,
            resourceType: 'change_patch',
            resourceId: item.id,
            summary: `Created ${item.kind} item "${item.title}"`,
          });
          return { ...item, evaluation: evaluateChangeOrPatchItem(item) };
        });
        return sendJson(res, 201, { changePatchItem: created });
      }

      const chgApproveMatch = pathname.match(/^\/api\/change-patches\/([^/]+)\/approve$/);
      if (method === 'POST' && chgApproveMatch) {
        const actor = requireAuth(req, 'changes:approve');
        const body = await readJsonBody(req);
        const itemId = decodeURIComponent(chgApproveMatch[1]);
        const esig = verifyActorEsigReauth(
          actor,
          body.esigPin,
          body.signatureMeaning || 'CORE_BGP_CHANGE_PATCH_APPROVED',
          ['CORE_BGP_CHANGE_PATCH_APPROVED']
        );

        const approved = store.mutate((st) => {
          const item = (st.changePatchItems || []).find((m) => m.id === itemId);
          if (!item) {
            const err = new Error(`Change/Patch record "${itemId}" not found`);
            err.status = 404;
            err.code = 'CHANGE_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, item.telcoRegion);
          requireNotSelfApproval(actor, item.createdBy);

          const targetStatus =
            body.status
              ? String(body.status).toUpperCase()
              : item.kind === 'TELCO_CVE_PATCH'
              ? 'PATCHED'
              : 'APPROVED';

          const candidate = {
            ...item,
            nocDirectorAuthorized:
              body.nocDirectorAuthorized !== undefined
                ? Boolean(body.nocDirectorAuthorized)
                : item.nocDirectorAuthorized,
            changeTicketApproved:
              body.changeTicketApproved !== undefined
                ? Boolean(body.changeTicketApproved)
                : item.changeTicketApproved,
            pawMfaRecorded:
              body.pawMfaRecorded !== undefined ? Boolean(body.pawMfaRecorded) : item.pawMfaRecorded,
            noOffshoreUnauthorizedAdmin:
              body.noOffshoreUnauthorizedAdmin !== undefined
                ? Boolean(body.noOffshoreUnauthorizedAdmin)
                : item.noOffshoreUnauthorizedAdmin,
            compensatingControls:
              body.compensatingControls !== undefined
                ? String(body.compensatingControls)
                : item.compensatingControls,
            status: targetStatus,
          };

          const check = evaluateChangeOrPatchItem(candidate);
          if (!check.compliant) {
            const err = new Error(`Cannot approve change/patch item: ${check.blockers.join('; ')}`);
            err.status = 409;
            err.code = 'CHANGE_NOT_COMPLIANT';
            throw err;
          }

          item.nocDirectorAuthorized = candidate.nocDirectorAuthorized;
          item.changeTicketApproved = candidate.changeTicketApproved;
          item.pawMfaRecorded = candidate.pawMfaRecorded;
          item.noOffshoreUnauthorizedAdmin = candidate.noOffshoreUnauthorizedAdmin;
          item.compensatingControls = candidate.compensatingControls;

          item.status = targetStatus;
          item.approvedBy = actor.id;
          item.approvedAt = esig.signedAt;
          item.esig = esig;
          const cert = signCertificate(st, 'TSCH1', {
            itemId: item.id,
            networkId: item.networkId,
            kind: item.kind,
            status: item.status,
            approvedBy: esig,
          });
          item.certificate = cert.token;
          appendAudit(st, {
            action: 'CHANGE_PATCH_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: item.telcoRegion,
            resourceType: 'change_patch',
            resourceId: item.id,
            summary: `Dual-control approved ${item.kind} "${item.title}" (${item.status}) with Ed25519 TSCH1`,
            details: { kid: cert.kid },
          });
          return { changePatchItem: item, certificate: cert.token, kid: cert.kid };
        });

        await notifyEvent('change.approved', { itemId, certificate: approved.certificate }, approved.changePatchItem.telcoRegion);
        return sendJson(res, 200, approved);
      }

      // 24h Ofcom/NIS2 & 7-Day FCC CPNI Breach Studio
      if (method === 'GET' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:read');
        const netFilter = parsedUrl.searchParams.get('networkId');
        const incidents = (store.getState().incidents || [])
          .filter(
            (i) =>
              canAccessTelcoRegion(actor, i.telcoRegion) &&
              (!netFilter || i.networkId === netFilter)
          )
          .map((i) => ({ ...i, evaluation: evaluateTelcoIncident(i) }));
        return sendJson(res, 200, { incidents });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:write');
        const body = await readJsonBody(req);
        const net = getNetworkOrThrow(store.getState(), body.networkId);
        requireRegionAccess(actor, net.telcoRegion);

        const created = store.mutate((st) => {
          const inc = {
            id: randomId('inc'),
            networkId: net.id,
            telcoRegion: net.telcoRegion,
            category: String(body.category || 'BGP_HIJACK_OR_ROUTE_LEAK').toUpperCase(),
            severity: String(body.severity || 'CRITICAL').toUpperCase(),
            status: 'OPEN',
            involvesCpniOrLawfulIntercept: Boolean(body.involvesCpniOrLawfulIntercept),
            detectedAt: body.detectedAt || new Date().toISOString(),
            ofcomNis2NotifiedAt: body.ofcomNis2NotifiedAt || null,
            fccCpniNotifiedAt: body.fccCpniNotifiedAt || null,
            emergencyCallingVerified: Boolean(body.emergencyCallingVerified),
            summary: String(body.summary || 'Telecom security incident reported').trim(),
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.incidents.push(inc);
          appendAudit(st, {
            action: 'TELCO_INCIDENT_LOGGED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: net.telcoRegion,
            resourceType: 'incident',
            resourceId: inc.id,
            summary: `Logged ${inc.severity} telecom incident (${inc.category})`,
          });
          return { ...inc, evaluation: evaluateTelcoIncident(inc) };
        });

        await notifyEvent('incident.logged', { incidentId: created.id, category: created.category }, net.telcoRegion);
        return sendJson(res, 201, { incident: created });
      }

      const incNotifyMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/notify$/);
      if (method === 'POST' && incNotifyMatch) {
        const actor = requireAuth(req, 'incidents:write');
        const body = await readJsonBody(req);
        const incId = decodeURIComponent(incNotifyMatch[1]);
        const updated = store.mutate((st) => {
          const inc = (st.incidents || []).find((i) => i.id === incId);
          if (!inc) {
            const err = new Error(`Incident "${incId}" not found`);
            err.status = 404;
            err.code = 'INCIDENT_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, inc.telcoRegion);
          const nowIso = new Date().toISOString();
          if (body.markOfcomNis2Notified !== false) inc.ofcomNis2NotifiedAt = nowIso;
          if (body.markFccCpniNotified) inc.fccCpniNotifiedAt = nowIso;
          if (body.emergencyCallingVerified !== undefined) inc.emergencyCallingVerified = Boolean(body.emergencyCallingVerified);
          if (body.status) inc.status = String(body.status).toUpperCase();
          appendAudit(st, {
            action: 'TELCO_INCIDENT_NOTIFIED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: inc.telcoRegion,
            resourceType: 'incident',
            resourceId: inc.id,
            summary: `Recorded regulator notification for incident ${inc.id}`,
          });
          return { ...inc, evaluation: evaluateTelcoIncident(inc) };
        });
        return sendJson(res, 200, { incident: updated });
      }

      const incCloseMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/);
      if (method === 'POST' && incCloseMatch) {
        const actor = requireAuth(req, 'incidents:close');
        const body = await readJsonBody(req);
        const incId = decodeURIComponent(incCloseMatch[1]);
        const esig = verifyActorEsigReauth(
          actor,
          body.esigPin,
          body.signatureMeaning || 'OFCOM_FCC_BREACH_INCIDENT_CLOSED',
          ['OFCOM_FCC_BREACH_INCIDENT_CLOSED']
        );

        const closed = store.mutate((st) => {
          const inc = (st.incidents || []).find((i) => i.id === incId);
          if (!inc) {
            const err = new Error(`Incident "${incId}" not found`);
            err.status = 404;
            err.code = 'INCIDENT_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, inc.telcoRegion);
          requireNotSelfApproval(actor, inc.createdBy);
          const nowIso = new Date().toISOString();
          if (!inc.ofcomNis2NotifiedAt) inc.ofcomNis2NotifiedAt = nowIso;
          if (inc.involvesCpniOrLawfulIntercept && !inc.fccCpniNotifiedAt) inc.fccCpniNotifiedAt = nowIso;
          inc.emergencyCallingVerified = true;
          inc.status = 'CLOSED';
          inc.closedBy = actor.id;
          inc.closedAt = esig.signedAt;
          inc.resolutionNotes = String(body.resolutionNotes || 'Contained, signaling firewall patched, Ofcom/NIS2 & FCC CPNI dossier filed').trim();
          inc.esig = esig;
          const cert = signCertificate(st, 'TSIN1', {
            incidentId: inc.id,
            networkId: inc.networkId,
            category: inc.category,
            closedBy: esig,
          });
          inc.certificate = cert.token;
          appendAudit(st, {
            action: 'TELCO_INCIDENT_CLOSED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: inc.telcoRegion,
            resourceType: 'incident',
            resourceId: inc.id,
            summary: `Dual-control closed telecom incident ${inc.id} with Ed25519 TSIN1`,
            details: { kid: cert.kid },
          });
          return { incident: inc, certificate: cert.token, kid: cert.kid };
        });

        await notifyEvent('incident.closed', { incidentId: incId, certificate: closed.certificate }, closed.incident.telcoRegion);
        return sendJson(res, 200, closed);
      }

      // RAN / Core Equipment Vendors
      if (method === 'GET' && pathname === '/api/vendors') {
        const actor = requireAuth(req, 'vendors:read');
        const vendors = (store.getState().ranCoreVendors || []).filter((v) =>
          canAccessTelcoRegion(actor, v.telcoRegion)
        );
        return sendJson(res, 200, { vendors });
      }

      if (method === 'POST' && pathname === '/api/vendors') {
        const actor = requireAuth(req, 'vendors:write');
        const body = await readJsonBody(req);
        const net = body.networkId && body.networkId !== 'NETWORK_ALL' ? getNetworkOrThrow(store.getState(), body.networkId) : null;
        const telcoRegion = (net && net.telcoRegion) || String(body.telcoRegion || 'UK_OFCOM_TSA').toUpperCase();
        requireRegionAccess(actor, telcoRegion);

        const created = store.mutate((st) => {
          const vendor = {
            id: randomId('vnd'),
            networkId: net ? net.id : 'NETWORK_ALL',
            telcoRegion,
            vendorName: String(body.vendorName || 'RAN / Core Equipment Vendor').trim(),
            productLine: String(body.productLine || '5G Core / RAN / BGP Optical Systems').trim(),
            isHighRiskVendor: Boolean(body.isHighRiskVendor),
            deployedInCore: Boolean(body.deployedInCore),
            fccCoveredListCleared: Boolean(body.fccCoveredListCleared),
            signedFirmwareSbom: Boolean(body.signedFirmwareSbom),
            tsa24hVulnerabilitySla: Boolean(body.tsa24hVulnerabilitySla),
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.ranCoreVendors.push(vendor);
          appendAudit(st, {
            action: 'RAN_CORE_VENDOR_SUBMITTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: telcoRegion,
            resourceType: 'vendor',
            resourceId: vendor.id,
            summary: `Submitted RAN/Core equipment vendor "${vendor.vendorName}"`,
          });
          return vendor;
        });
        return sendJson(res, 201, { vendor: created });
      }

      const vndApproveMatch = pathname.match(/^\/api\/vendors\/([^/]+)\/approve$/);
      if (method === 'POST' && vndApproveMatch) {
        const actor = requireAuth(req, 'vendors:approve');
        const body = await readJsonBody(req);
        const vendorId = decodeURIComponent(vndApproveMatch[1]);
        const esig = verifyActorEsigReauth(
          actor,
          body.esigPin,
          body.signatureMeaning || 'RAN_CORE_VENDOR_HRV_APPROVED',
          ['RAN_CORE_VENDOR_HRV_APPROVED']
        );

        const approved = store.mutate((st) => {
          const v = (st.ranCoreVendors || []).find((x) => x.id === vendorId);
          if (!v) {
            const err = new Error(`RAN/Core vendor "${vendorId}" not found`);
            err.status = 404;
            err.code = 'VENDOR_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, v.telcoRegion);
          requireNotSelfApproval(actor, v.createdBy);
          if (v.isHighRiskVendor && v.deployedInCore) {
            const err = new Error('UK TSA / EU 5G Toolbox 0% HRV Core Ban: cannot approve High-Risk Vendor for Core deployment');
            err.status = 409;
            err.code = 'HRV_CORE_BAN_VIOLATION';
            throw err;
          }

          v.status = 'APPROVED';
          v.approvedBy = actor.id;
          v.approvedAt = esig.signedAt;
          v.esig = esig;
          const cert = signCertificate(st, 'TSVN1', {
            vendorId: v.id,
            vendorName: v.vendorName,
            networkId: v.networkId,
            isHighRiskVendor: v.isHighRiskVendor,
            approvedBy: esig,
          });
          v.certificate = cert.token;
          appendAudit(st, {
            action: 'RAN_CORE_VENDOR_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: v.telcoRegion,
            resourceType: 'vendor',
            resourceId: v.id,
            summary: `Dual-control approved vendor "${v.vendorName}" with Ed25519 TSVN1`,
            details: { kid: cert.kid },
          });
          return { vendor: v, certificate: cert.token, kid: cert.kid };
        });

        await notifyEvent('vendor.approved', { vendorId, certificate: approved.certificate }, approved.vendor.telcoRegion);
        return sendJson(res, 200, approved);
      }

      // Statutory Remediation Waivers (Non-Waivable Guard on TELCO-INC-1 & TELCO-INC-2)
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:read');
        const waivers = (store.getState().waivers || []).filter((w) =>
          canAccessTelcoRegion(actor, w.telcoRegion)
        );
        return sendJson(res, 200, { waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:write');
        const body = await readJsonBody(req);
        const net = getNetworkOrThrow(store.getState(), body.networkId);
        requireRegionAccess(actor, net.telcoRegion);
        const waivedRef = String(body.waivedRef || '').trim().toUpperCase();
        if (NON_WAIVABLE_CODES.has(waivedRef)) {
          return sendJson(res, 403, {
            error: `Statutory control "${waivedRef}" (24h Ofcom/NIS2 / 7-Day FCC CPNI Breach Reporting & Emergency 999/911 Resilience) is NON-WAIVABLE`,
            code: 'NON_WAIVABLE_STATUTORY_CONTROL',
          });
        }

        const created = store.mutate((st) => {
          const w = {
            id: randomId('wav'),
            networkId: net.id,
            telcoRegion: net.telcoRegion,
            waivedRef,
            justification: String(body.justification || 'Time-boxed Ofcom/NIS2 remediation schedule').trim(),
            compensatingControls: String(body.compensatingControls || 'Temporary ACL & 24/7 SOC packet inspection').trim(),
            expiresAt: body.expiresAt || new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString(),
            status: 'PENDING_APPROVAL',
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.waivers.push(w);
          appendAudit(st, {
            action: 'WAIVER_REQUESTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: net.telcoRegion,
            resourceType: 'waiver',
            resourceId: w.id,
            summary: `Requested time-boxed remediation waiver for ${w.waivedRef}`,
          });
          return w;
        });
        return sendJson(res, 201, { waiver: created });
      }

      const wavApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && wavApproveMatch) {
        const actor = requireAuth(req, 'waivers:approve');
        const body = await readJsonBody(req);
        const waiverId = decodeURIComponent(wavApproveMatch[1]);
        const esig = verifyActorEsigReauth(
          actor,
          body.esigPin,
          body.signatureMeaning || 'TELCO_REMEDIATION_WAIVER_APPROVED',
          ['TELCO_REMEDIATION_WAIVER_APPROVED']
        );

        const approved = store.mutate((st) => {
          const w = (st.waivers || []).find((x) => x.id === waiverId);
          if (!w) {
            const err = new Error(`Waiver "${waiverId}" not found`);
            err.status = 404;
            err.code = 'WAIVER_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, w.telcoRegion);
          requireNotSelfApproval(actor, w.createdBy);
          w.status = 'APPROVED';
          w.approvedBy = actor.id;
          w.approvedAt = esig.signedAt;
          w.esig = esig;
          const cert = signCertificate(st, 'TSWA1', {
            waiverId: w.id,
            networkId: w.networkId,
            waivedRef: w.waivedRef,
            expiresAt: w.expiresAt,
            approvedBy: esig,
          });
          w.certificate = cert.token;
          appendAudit(st, {
            action: 'WAIVER_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: w.telcoRegion,
            resourceType: 'waiver',
            resourceId: w.id,
            summary: `Dual-control approved waiver ${w.id} (${w.waivedRef}) with Ed25519 TSWA1`,
            details: { kid: cert.kid },
          });
          return { waiver: w, certificate: cert.token, kid: cert.kid };
        });

        return sendJson(res, 200, approved);
      }

      // Governance BGP / Core Network Change Freeze
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, 'governance:freeze');
        const body = await readJsonBody(req);
        const networkId = String(body.networkId || 'ALL');
        let telcoRegion = 'ALL';
        if (networkId !== 'ALL') {
          const net = getNetworkOrThrow(store.getState(), networkId);
          requireRegionAccess(actor, net.telcoRegion);
          telcoRegion = net.telcoRegion;
        }
        const freeze = store.mutate((st) => {
          const f = {
            id: randomId('frz'),
            networkId,
            telcoRegion,
            reason: String(body.reason || 'Emergency BGP/Core Freeze — Active Signaling or Routing Threat').trim(),
            active: true,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.freezes.push(f);
          appendAudit(st, {
            action: 'GOVERNANCE_FREEZE_ENABLED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: telcoRegion,
            resourceType: 'freeze',
            resourceId: f.id,
            summary: `Activated carrier change freeze on ${networkId}: ${f.reason}`,
          });
          return f;
        });
        await notifyEvent('governance.freeze', { freezeId: freeze.id, networkId }, telcoRegion);
        return sendJson(res, 201, { freeze });
      }

      const freezeLiftMatch = pathname.match(/^\/api\/governance\/freeze\/([^/]+)\/lift$/);
      if (method === 'POST' && freezeLiftMatch) {
        const actor = requireAuth(req, 'governance:freeze');
        const freezeId = decodeURIComponent(freezeLiftMatch[1]);
        const lifted = store.mutate((st) => {
          const f = (st.freezes || []).find((x) => x.id === freezeId);
          if (!f) {
            const err = new Error(`Freeze "${freezeId}" not found`);
            err.status = 404;
            err.code = 'FREEZE_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, f.telcoRegion);
          f.active = false;
          f.liftedBy = actor.id;
          f.liftedAt = new Date().toISOString();
          appendAudit(st, {
            action: 'GOVERNANCE_FREEZE_LIFTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: f.telcoRegion,
            resourceType: 'freeze',
            resourceId: f.id,
            summary: `Lifted carrier change freeze ${f.id}`,
          });
          return f;
        });
        return sendJson(res, 200, { freeze: lifted });
      }

      // Carrier Posture Radar (TSPR1)
      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, 'radar:run');
        const report = store.mutate((st) => {
          const rep = runCarrierRadar(st, actor);
          appendAudit(st, {
            action: 'CARRIER_POSTURE_RADAR_RUN',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: actor.regionScope || 'ALL',
            resourceType: 'radar',
            resourceId: rep.kid,
            summary: `Ran Carrier Posture Radar (${rep.networksPassed}/${rep.totalNetworks} passed, ${rep.alertsCount} alerts)`,
          });
          return rep;
        });
        await notifyEvent('radar.completed', { alertsCount: report.alertsCount, certificate: report.certificate }, actor.regionScope || 'ALL');
        return sendJson(res, 200, report);
      }

      // Ed25519 Signing Key Rotation (Dual-Key JWKS)
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, 'keys:rotate');
        const rotated = store.mutate((st) => {
          const key = rotateSigningKey(st, actor);
          appendAudit(st, {
            action: 'SIGNING_KEY_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'jwks',
            resourceId: key.kid,
            summary: `Rotated Ed25519 signing key to ${key.kid}`,
          });
          return { newKid: key.kid, jwks: getJwksDocument(st) };
        });
        return sendJson(res, 200, rotated);
      }

      // 10-Year AES-256-GCM Telecom Regulatory Evidence Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:read');
        const st = store.getState();
        const records = ((st.vault && st.vault.records) || [])
          .filter((r) => canAccessTelcoRegion(actor, r.telcoRegion))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, { activeKekId: st.vault ? st.vault.activeKekId : null, records });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:write');
        const body = await readJsonBody(req);
        let telcoRegion = String(body.telcoRegion || 'UK_OFCOM_TSA').toUpperCase();
        if (body.networkId && body.networkId !== 'global') {
          const net = getNetworkOrThrow(store.getState(), body.networkId);
          telcoRegion = net.telcoRegion;
        }
        requireRegionAccess(actor, telcoRegion);
        const rec = store.mutate((st) => {
          const meta = storeVaultDocument(st, { ...body, telcoRegion }, actor);
          appendAudit(st, {
            action: 'VAULT_DOCUMENT_STORED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: telcoRegion,
            resourceType: 'vault',
            resourceId: meta.id,
            summary: `Stored AES-256-GCM regulatory vault document "${meta.title}"`,
          });
          return meta;
        });
        return sendJson(res, 201, { record: rec });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, 'vault:rotate');
        const rot = store.mutate((st) => {
          const resRot = rotateVaultKek(st, actor);
          appendAudit(st, {
            action: 'VAULT_KEK_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'vault',
            resourceId: resRot.newKekId,
            summary: `Rotated AES-256-GCM Vault KEK (${resRot.rewrapped} DEKs rewrapped)`,
          });
          return resRot;
        });
        return sendJson(res, 200, rot);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        const actor = requireAuth(req, 'vault:decrypt');
        const recId = decodeURIComponent(vaultDecryptMatch[1]);
        const st = store.getState();
        const found = ((st.vault && st.vault.records) || []).find((r) => r.id === recId);
        if (found) requireRegionAccess(actor, found.telcoRegion);
        const doc = decryptVaultDocument(st, recId);
        store.mutate((s) => {
          appendAudit(s, {
            action: 'VAULT_DOCUMENT_DECRYPTED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: doc.telcoRegion,
            resourceType: 'vault',
            resourceId: recId,
            summary: `Decrypted regulatory vault document "${doc.title}"`,
          });
        });
        return sendJson(res, 200, { document: doc });
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, 'vault:hold');
        const body = await readJsonBody(req);
        const recId = decodeURIComponent(vaultHoldMatch[1]);
        const st = store.getState();
        const found = ((st.vault && st.vault.records) || []).find((r) => r.id === recId);
        if (found) requireRegionAccess(actor, found.telcoRegion);
        const meta = store.mutate((s) => {
          const m = setVaultLegalHold(s, recId, body.legalHold !== false, body.reason);
          appendAudit(s, {
            action: 'VAULT_LEGAL_HOLD_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: m.telcoRegion,
            resourceType: 'vault',
            resourceId: recId,
            summary: `Set legalHold=${m.legalHold} on vault document ${recId}`,
          });
          return m;
        });
        return sendJson(res, 200, { record: meta });
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, 'vault:shred');
        const body = await readJsonBody(req);
        const recId = decodeURIComponent(vaultShredMatch[1]);
        const st = store.getState();
        const found = ((st.vault && st.vault.records) || []).find((r) => r.id === recId);
        if (found) requireRegionAccess(actor, found.telcoRegion);
        const meta = store.mutate((s) => {
          const m = shredVaultDocument(s, recId, { overrideRetention: Boolean(body.overrideRetention) });
          appendAudit(s, {
            action: 'VAULT_DOCUMENT_SHREDDED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: m.telcoRegion,
            resourceType: 'vault',
            resourceId: recId,
            summary: `Cryptographically shredded vault document ${recId}`,
          });
          return m;
        });
        return sendJson(res, 200, { record: meta });
      }

      // Zero-Leakage External Regulator / RAN Vendor Portal (TSXP1)
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const invites = (store.getState().portalInvites || [])
          .filter((i) => canAccessTelcoRegion(actor, i.telcoRegion))
          .map(({ pinHash, ...rest }) => rest);
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        const net = getNetworkOrThrow(store.getState(), body.networkId);
        requireRegionAccess(actor, net.telcoRegion);
        const pin = String(body.pin || '335099');
        const invite = store.mutate((st) => {
          const inv = {
            id: randomId('inv'),
            inviteCode: String(body.inviteCode || `REG-${randomId('c').slice(-6).toUpperCase()}`).trim().toUpperCase(),
            pinHash: hashSecretPin(pin),
            portalRole: String(body.portalRole || 'OFCOM_NRA_INSPECTOR').toUpperCase(),
            organization: String(body.organization || 'National Telecom Regulatory Authority').trim(),
            networkId: net.id,
            telcoRegion: net.telcoRegion,
            status: 'ACTIVE',
            expiresAt: body.expiresAt || new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString(),
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          st.portalInvites.push(inv);
          appendAudit(st, {
            action: 'PORTAL_INVITE_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: net.telcoRegion,
            resourceType: 'portal_invite',
            resourceId: inv.id,
            summary: `Created ${inv.portalRole} portal invite ${inv.inviteCode}`,
          });
          const { pinHash, ...safe } = inv;
          return safe;
        });
        return sendJson(res, 201, { invite });
      }

      const inviteRevokeMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && inviteRevokeMatch) {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        const invId = decodeURIComponent(inviteRevokeMatch[1]);
        const revoked = store.mutate((st) => {
          const inv = (st.portalInvites || []).find((i) => i.id === invId);
          if (!inv) {
            const err = new Error(`Portal invite "${invId}" not found`);
            err.status = 404;
            err.code = 'INVITE_NOT_FOUND';
            throw err;
          }
          requireRegionAccess(actor, inv.telcoRegion);
          inv.status = 'REVOKED';
          inv.revokedAt = new Date().toISOString();
          if (body.jti) {
            if (!Array.isArray(st.revokedJtis)) st.revokedJtis = [];
            st.revokedJtis.push(String(body.jti));
          }
          appendAudit(st, {
            action: 'PORTAL_INVITE_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: inv.telcoRegion,
            resourceType: 'portal_invite',
            resourceId: inv.id,
            summary: `Revoked portal invite ${inv.inviteCode}`,
          });
          const { pinHash, ...safe } = inv;
          return safe;
        });
        return sendJson(res, 200, { invite: revoked });
      }

      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const code = String(body.inviteCode || '').trim().toUpperCase();
        const pin = String(body.pin || '').trim();
        const st = store.getState();
        const inv = (st.portalInvites || []).find((i) => i.inviteCode === code && i.status === 'ACTIVE');
        if (!inv || !verifySecretPin(pin, inv.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid inviteCode or PIN', code: 'PORTAL_AUTH_FAILED' });
        }
        if (inv.expiresAt && new Date(inv.expiresAt).getTime() < Date.now()) {
          return sendJson(res, 401, { error: 'Portal invite expired', code: 'INVITE_EXPIRED' });
        }
        const signed = signPortalToken(st, {
          inviteId: inv.id,
          inviteCode: inv.inviteCode,
          portalRole: inv.portalRole,
          organization: inv.organization,
          networkId: inv.networkId,
          telcoRegion: inv.telcoRegion,
        });
        store.mutate((s) => {
          appendAudit(s, {
            action: 'PORTAL_SESSION_ISSUED',
            actorId: inv.id,
            actorRole: inv.portalRole,
            regionScope: inv.telcoRegion,
            resourceType: 'portal',
            resourceId: inv.networkId,
            summary: `Issued TSXP1 portal token for ${inv.organization}`,
          });
        });
        return sendJson(res, 200, {
          token: signed.token,
          jti: signed.payload.jti,
          portalRole: inv.portalRole,
          organization: inv.organization,
          networkId: inv.networkId,
          expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/api/portal/view') {
        const { payload } = requirePortalAuth(req);
        const st = store.getState();
        const bundle = buildTelcoDossierBundle(st, payload.networkId);
        // Zero-leakage projection: strictly scoped to the single invited network, no internal API keys, no raw vault ciphertexts
        return sendJson(res, 200, {
          portalSession: {
            portalRole: payload.portalRole,
            organization: payload.organization,
            networkId: payload.networkId,
          },
          network: {
            id: bundle.network.id,
            name: bundle.network.name,
            operatorName: bundle.network.operatorName,
            asn: bundle.network.asn,
            plmnId: bundle.network.plmnId,
            regulatorId: bundle.network.regulatorIdFormatted,
            tsaTier: bundle.network.tsaTier,
            hrvCoreSharePct: bundle.network.hrvCoreSharePct,
            hrvRanSharePct: bundle.network.hrvRanSharePct,
            rpkiRoaCoveragePct: bundle.network.rpkiRoaCoveragePct,
          },
          gate: bundle.gate,
          controls: bundle.controls.map((c) => ({
            code: c.code,
            pillar: c.pillar,
            title: c.title,
            status: c.status,
          })),
          networkNodes: bundle.networkNodes.map((a) => ({
            id: a.id,
            name: a.name,
            networkPlane: a.networkPlane,
            vendorName: a.vendorName,
            hrvVendorFlag: a.hrvVendorFlag,
            rpkiRovDropInvalid: a.rpkiRovDropInvalid,
            signalingFirewallActive: a.signalingFirewallActive,
            approvalStatus: a.approvalStatus,
          })),
          vaultEvidence: bundle.vaultEvidence,
          jwks: bundle.jwks,
        });
      }

      if (method === 'POST' && pathname === '/api/portal/vendor-submission') {
        const { payload } = requirePortalAuth(req);
        const body = await readJsonBody(req);
        const created = store.mutate((st) => {
          const vendor = {
            id: randomId('vnd'),
            networkId: payload.networkId,
            telcoRegion: payload.telcoRegion,
            vendorName: String(body.vendorName || payload.organization).trim(),
            productLine: String(body.productLine || '5G RAN / Core Component').trim(),
            isHighRiskVendor: Boolean(body.isHighRiskVendor),
            deployedInCore: Boolean(body.deployedInCore),
            fccCoveredListCleared: Boolean(body.fccCoveredListCleared),
            signedFirmwareSbom: Boolean(body.signedFirmwareSbom),
            tsa24hVulnerabilitySla: Boolean(body.tsa24hVulnerabilitySla),
            status: 'PENDING_APPROVAL',
            submittedViaPortal: true,
            createdBy: payload.inviteId,
            createdAt: new Date().toISOString(),
          };
          st.ranCoreVendors.push(vendor);
          appendAudit(st, {
            action: 'PORTAL_VENDOR_ATTESTATION_SUBMITTED',
            actorId: payload.inviteId,
            actorRole: payload.portalRole,
            regionScope: payload.telcoRegion,
            resourceType: 'vendor',
            resourceId: vendor.id,
            summary: `External portal vendor HRV/SBOM attestation submitted by ${vendor.vendorName}`,
          });
          return vendor;
        });
        return sendJson(res, 201, { vendor: created });
      }

      // Webhooks & Dual-Secret Rotation + Replay
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, 'webhooks:read');
        const st = store.getState();
        return sendJson(res, 200, {
          webhooks: st.webhooks || [],
          deliveries: st.webhookDeliveries || [],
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
            regionScope: 'ALL',
            resourceType: 'webhook',
            resourceId: h.id,
            summary: `Registered webhook "${h.name}" -> ${h.url}`,
          });
          return h;
        });
        return sendJson(res, 201, { webhook: hook });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, 'webhooks:write');
        const whId = decodeURIComponent(whRotateMatch[1]);
        const hook = store.mutate((st) => {
          const h = rotateWebhookSecret(st, whId);
          appendAudit(st, {
            action: 'WEBHOOK_SECRET_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook',
            resourceId: h.id,
            summary: `Rotated dual-secret HMAC signing key for webhook ${h.id}`,
          });
          return h;
        });
        return sendJson(res, 200, { webhook: hook });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(req, 'webhooks:write');
        const delId = decodeURIComponent(whReplayMatch[1]);
        const delivery = await replayDelivery(store.getState(), delId, { allowLoopback: allowLoopbackWebhooks });
        store.mutate((st) => {
          appendAudit(st, {
            action: 'WEBHOOK_DELIVERY_REPLAYED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook_delivery',
            resourceId: delivery.id,
            summary: `Replayed webhook delivery ${delId} -> ${delivery.status}`,
          });
        });
        return sendJson(res, 200, { delivery });
      }

      // Formula-Safe UTF-8 BOM CSV Exports
      if (method === 'GET' && pathname === '/api/exports/nodes.csv') {
        const actor = requireAuth(req, 'exports:read');
        const csv = exportNetworkNodesCsv(store.getState(), actor.regionScope || 'ALL');
        return sendText(res, 200, csv, 'text/csv; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
        const actor = requireAuth(req, 'exports:read');
        const csv = exportIncidentsCsv(store.getState(), actor.regionScope || 'ALL');
        return sendText(res, 200, csv, 'text/csv; charset=utf-8');
      }

      // Tamper-Evident SHA-256 Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, 'audit:read');
        const entries = (store.getState().auditLog || []).filter((e) =>
          canAccessTelcoRegion(actor, e.regionScope)
        );
        return sendJson(res, 200, { auditLog: entries });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        requireAuth(req, 'audit:read');
        return sendJson(res, 200, verifyAuditChain(store.getState().auditLog || []));
      }

      return sendJson(res, 404, { error: `Route ${method} ${pathname} not found`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = Number.isInteger(err.status) ? err.status : 500;
      return sendJson(res, status, {
        error: err.message || 'Internal server error',
        code: err.code || 'INTERNAL_ERROR',
      });
    }
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      if (!res.headersSent) {
        sendJson(res, 500, { error: err.message || 'Unhandled server error', code: 'INTERNAL_ERROR' });
      }
    });
  });

  return {
    server,
    store,
    sseHub,
    listen(port = Number(process.env.PORT || 3116), host = '127.0.0.1') {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => {
          server.removeListener('error', reject);
          const addr = server.address();
          resolve({
            port: addr.port,
            host: addr.address,
            url: `http://${addr.address}:${addr.port}`,
          });
        });
      });
    },
    close() {
      return new Promise((resolve) => {
        sseHub.closeAll();
        if (typeof server.closeAllConnections === 'function') {
          server.closeAllConnections();
        }
        server.close(() => resolve());
      });
    },
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3116);
  const app = createTelcoSecForgeServer({
    allowLoopbackWebhooks: process.env.TELCOSECFORGE_ALLOW_LOOPBACK === '1',
  });
  app.listen(port).then(({ url }) => {
    console.log(`TelcoSecForge UK TSA / EU 5G / US FCC CPNI & BGP RPKI Compliance Studio listening on ${url}`);
  });
}

module.exports = { createTelcoSecForgeServer };
