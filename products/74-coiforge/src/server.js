'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const {
  assertNoPrototypePollution,
  hashApiKey,
  getJwks,
  rotateSigningKeys,
  verifyPortalToken,
  verifyAuditChain,
  appendAudit,
} = require('./security');
const { AM_BEST_SCALE, COVERAGE_LINES, ISO_ENDORSEMENTS, listCarriers, upsertCustomCarrier } = require('./carrier-engine');
const { lintRequirementTemplate, createRequirementTemplate } = require('./requirement-engine');
const { registerVendor, submitCoi, evaluateVendorCompliance, verifyAndSealCoi, getPortfolioSummary } = require('./coi-engine');
const {
  evaluatePaymentGate,
  setVendorApHold,
  setGlobalApFreeze,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  runRadarSweep,
  createBrokerInvite,
  authenticateBrokerInvite,
  getBrokerPortalView,
  submitBrokerRenewalCoi,
  revokeBrokerToken,
} = require('./governance-engine');
const {
  storeVaultArtifact,
  listVaultArtifacts,
  decryptVaultArtifact,
  setLegalHold,
  shredVaultArtifact,
  rotateVaultKek,
} = require('./vault-engine');
const { registerWebhook, rotateWebhookSecret, dispatchEvent, replayDelivery } = require('./webhook-engine');
const {
  exportComplianceCsv,
  exportExpiryRadarCsv,
  exportAuditCsv,
  renderA4CompliancePackHtml,
  renderPrometheusMetrics,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'",
};

const ROLE_PREFIX = {
  admin: 'ci_adm_',
  risk_manager: 'ci_rsk_',
  procurement: 'ci_prc_',
  ap_finance: 'ci_apf_',
  auditor: 'ci_aud_',
  observer: 'ci_obs_',
};

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
  });
  res.end(body);
}

function sendBuffer(res, status, buf, contentType, extraHeaders = {}) {
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...extraHeaders,
  });
  res.end(buf);
}

function readJsonBody(req, maxBytes = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error('Request payload too large');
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
        resolve(parsed);
      } catch (err) {
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(err);
        const parseErr = new Error('Invalid JSON request body');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

function authenticateApiKey(state, req) {
  const auth = req.headers.authorization || '';
  const queryKey = new URL(req.url, 'http://localhost').searchParams.get('apiKey') || '';
  let rawKey = '';
  if (auth.startsWith('Bearer ')) {
    rawKey = auth.slice(7).trim();
  } else if (req.headers['x-api-key']) {
    rawKey = String(req.headers['x-api-key']).trim();
  } else if (queryKey) {
    rawKey = queryKey.trim();
  }
  if (!rawKey) return null;
  const h = hashApiKey(rawKey);
  const keyRec = (state.apiKeys || []).find((k) => k.active && k.keyHash === h);
  return keyRec || null;
}

function requireRole(actor, allowedRoles) {
  if (!actor || !allowedRoles.includes(actor.role)) {
    const err = new Error(`Insufficient role privileges (${actor ? actor.role : 'none'})`);
    err.status = 403;
    err.code = 'FORBIDDEN_ROLE';
    throw err;
  }
}

function assertEntityAccess(actor, entityId) {
  if (!entityId) return;
  if (actor && Array.isArray(actor.entityIds) && actor.entityIds.length > 0) {
    if (!actor.entityIds.includes(entityId)) {
      const err = new Error(`API key is not authorized for entity: ${entityId}`);
      err.status = 403;
      err.code = 'ENTITY_SCOPE_FORBIDDEN';
      throw err;
    }
  }
}

function serveStaticFile(res, relPath, contentType) {
  const full = path.join(PUBLIC_DIR, relPath);
  if (!fs.existsSync(full)) {
    return sendJson(res, 404, { error: 'Static asset not found' });
  }
  const buf = fs.readFileSync(full);
  return sendBuffer(res, 200, buf, contentType);
}

function createServer(options = {}) {
  const dataFile = options.dataFile || null;
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  async function emitDomainEvent(eventType, payload) {
    sseHub.broadcast(eventType, payload);
    const results = await dispatchEvent(store.getState(), eventType, payload, {
      allowLocalhost: allowLocalhostWebhooks,
    });
    if (results.length > 0) store.persist();
    return results;
  }

  const server = http.createServer(async (req, res) => {
    const parsedUrl = new URL(req.url, 'http://localhost');
    const pathname = parsedUrl.pathname;
    const method = req.method.toUpperCase();

    try {
      // 1. Public & Static Assets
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
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, { status: 'ok', product: 'COIForge', version: '1.0.0', ts: new Date().toISOString() });
      }
      if (method === 'GET' && pathname === '/.well-known/coiforge-keys.json') {
        return sendJson(res, 200, getJwks(store.getState()));
      }
      if (method === 'GET' && pathname === '/metrics') {
        const text = renderPrometheusMetrics(store.getState());
        return sendBuffer(res, 200, Buffer.from(text, 'utf8'), 'text/plain; version=0.0.4; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/api/widget/posture') {
        const entityId = parsedUrl.searchParams.get('entityId') || 'ent_us_hq';
        const summary = getPortfolioSummary(store.getState(), { entityId });
        const status =
          summary.expiredLapsedCount > 0 || summary.nonCompliantCount > 0
            ? 'ACTION_REQUIRED'
            : summary.expiringSoonCount > 0
              ? 'EXPIRING_SOON'
              : 'COMPLIANT';
        return sendJson(res, 200, {
          entityId,
          status,
          vendorCount: summary.vendorCount,
          compliantCount: summary.compliantCount,
          complianceRateBps: summary.complianceRateBps,
          uninsuredExposureFormatted: summary.totalUninsuredExposureFormatted,
        });
      }

      // 2. External Broker Renewal Portal (Zero-Leakage CIBP1)
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const result = store.mutate((st) => authenticateBrokerInvite(st, body.inviteId, body.pin));
        return sendJson(res, 200, result);
      }

      if (pathname === '/api/portal/dossier' || pathname === '/api/portal/renew') {
        const auth = req.headers.authorization || '';
        const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
        const check = verifyPortalToken(store.getState(), token);
        if (!check.valid) {
          return sendJson(res, 401, { error: 'Broker portal token invalid or revoked', code: check.code });
        }
        if (method === 'GET' && pathname === '/api/portal/dossier') {
          return sendJson(res, 200, getBrokerPortalView(store.getState(), check.payload));
        }
        if (method === 'POST' && pathname === '/api/portal/renew') {
          const body = await readJsonBody(req);
          const result = store.mutate((st) => submitBrokerRenewalCoi(st, check.payload, body));
          await emitDomainEvent('coi.broker_renewal_submitted', {
            vendorId: check.payload.vendorId,
            entityId: check.payload.entityId,
            coiId: result.coiId,
            complianceStatus: result.complianceStatus,
          });
          return sendJson(res, 201, result);
        }
      }

      // 3. Internal Authenticated RBAC API
      const actor = authenticateApiKey(store.getState(), req);
      if (!actor) {
        return sendJson(res, 401, { error: 'Valid COIForge API key required', code: 'UNAUTHORIZED' });
      }

      // Live SSE Stream
      if (method === 'GET' && pathname === '/api/events') {
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, { actorId: actor.id, entityIds: actor.entityIds });
        return;
      }

      // Metadata
      if (method === 'GET' && pathname === '/api/meta') {
        const st = store.getState();
        const entities =
          actor.entityIds && actor.entityIds.length > 0
            ? st.entities.filter((e) => actor.entityIds.includes(e.id))
            : st.entities;
        return sendJson(res, 200, {
          actor: { id: actor.id, name: actor.name, role: actor.role, entityIds: actor.entityIds },
          entities,
          coverageLines: COVERAGE_LINES,
          isoEndorsements: ISO_ENDORSEMENTS,
          amBestScale: AM_BEST_SCALE,
          governance: st.governance,
        });
      }

      // Portfolio Summary
      if (method === 'GET' && pathname === '/api/portfolio/summary') {
        const entityId = parsedUrl.searchParams.get('entityId') || undefined;
        if (entityId) assertEntityAccess(actor, entityId);
        const asOfDate = parsedUrl.searchParams.get('asOfDate') || undefined;
        return sendJson(
          res,
          200,
          getPortfolioSummary(store.getState(), { entityId, entityIds: actor.entityIds, asOfDate })
        );
      }

      // Carriers
      if (method === 'GET' && pathname === '/api/carriers') {
        return sendJson(res, 200, { carriers: listCarriers(store.getState()) });
      }
      if (method === 'POST' && pathname === '/api/carriers') {
        requireRole(actor, ['admin', 'risk_manager']);
        const body = await readJsonBody(req);
        const carrier = store.mutate((st) => upsertCustomCarrier(st, body, actor));
        return sendJson(res, 201, { carrier });
      }

      // Templates
      if (method === 'GET' && pathname === '/api/templates') {
        return sendJson(res, 200, { templates: store.getState().templates || [] });
      }
      if (method === 'POST' && pathname === '/api/templates/lint') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, lintRequirementTemplate(body));
      }
      if (method === 'POST' && pathname === '/api/templates') {
        requireRole(actor, ['admin', 'risk_manager']);
        const body = await readJsonBody(req);
        const template = store.mutate((st) => createRequirementTemplate(st, body, actor));
        return sendJson(res, 201, { template });
      }

      // Vendors
      if (method === 'GET' && pathname === '/api/vendors') {
        const entityId = parsedUrl.searchParams.get('entityId') || undefined;
        if (entityId) assertEntityAccess(actor, entityId);
        const asOfDate = parsedUrl.searchParams.get('asOfDate') || undefined;
        const st = store.getState();
        const vendors = (st.vendors || [])
          .filter((v) => {
            if (entityId && v.entityId !== entityId) return false;
            if (actor.entityIds && actor.entityIds.length > 0 && !actor.entityIds.includes(v.entityId)) return false;
            return true;
          })
          .map((v) => ({
            ...v,
            compliance: evaluateVendorCompliance(st, v.id, { asOfDate }),
          }));
        return sendJson(res, 200, { vendors });
      }
      if (method === 'POST' && pathname === '/api/vendors') {
        requireRole(actor, ['admin', 'risk_manager', 'procurement']);
        const body = await readJsonBody(req);
        assertEntityAccess(actor, body.entityId);
        const vendor = store.mutate((st) => registerVendor(st, body, actor));
        await emitDomainEvent('vendor.registered', { vendorId: vendor.id, entityId: vendor.entityId, name: vendor.name });
        return sendJson(res, 201, { vendor });
      }

      const vendorCompMatch = pathname.match(/^\/api\/vendors\/([^/]+)\/compliance$/);
      if (method === 'GET' && vendorCompMatch) {
        const vendorId = decodeURIComponent(vendorCompMatch[1]);
        const vendor = (store.getState().vendors || []).find((v) => v.id === vendorId);
        if (!vendor) return sendJson(res, 404, { error: 'Vendor not found', code: 'VENDOR_NOT_FOUND' });
        assertEntityAccess(actor, vendor.entityId);
        const asOfDate = parsedUrl.searchParams.get('asOfDate') || undefined;
        return sendJson(res, 200, { compliance: evaluateVendorCompliance(store.getState(), vendorId, { asOfDate }) });
      }

      const vendorHoldMatch = pathname.match(/^\/api\/vendors\/([^/]+)\/ap-hold$/);
      if (method === 'POST' && vendorHoldMatch) {
        requireRole(actor, ['admin', 'risk_manager', 'ap_finance']);
        const vendorId = decodeURIComponent(vendorHoldMatch[1]);
        const existing = (store.getState().vendors || []).find((v) => v.id === vendorId);
        if (!existing) return sendJson(res, 404, { error: 'Vendor not found', code: 'VENDOR_NOT_FOUND' });
        assertEntityAccess(actor, existing.entityId);
        const body = await readJsonBody(req);
        const vendor = store.mutate((st) => setVendorApHold(st, vendorId, body.apHold, body.reason, actor));
        await emitDomainEvent('vendor.ap_hold_updated', { vendorId, entityId: vendor.entityId, apHold: vendor.apHold });
        return sendJson(res, 200, { vendor });
      }

      // COIs
      if (method === 'GET' && pathname === '/api/cois') {
        const vendorId = parsedUrl.searchParams.get('vendorId') || undefined;
        const entityId = parsedUrl.searchParams.get('entityId') || undefined;
        if (entityId) assertEntityAccess(actor, entityId);
        const cois = (store.getState().cois || []).filter((c) => {
          if (vendorId && c.vendorId !== vendorId) return false;
          if (entityId && c.entityId !== entityId) return false;
          if (actor.entityIds && actor.entityIds.length > 0 && !actor.entityIds.includes(c.entityId)) return false;
          return true;
        });
        return sendJson(res, 200, { cois });
      }
      if (method === 'POST' && pathname === '/api/cois') {
        requireRole(actor, ['admin', 'risk_manager', 'procurement']);
        const body = await readJsonBody(req);
        const vendor = (store.getState().vendors || []).find((v) => v.id === body.vendorId);
        if (vendor) assertEntityAccess(actor, vendor.entityId);
        const result = store.mutate((st) => submitCoi(st, body, actor, 'INTERNAL_API'));
        await emitDomainEvent('coi.submitted', {
          coiId: result.coi.id,
          vendorId: result.coi.vendorId,
          entityId: result.coi.entityId,
          status: result.evaluation.status,
        });
        return sendJson(res, 201, result);
      }

      const coiVerifyMatch = pathname.match(/^\/api\/cois\/([^/]+)\/verify$/);
      if (method === 'POST' && coiVerifyMatch) {
        requireRole(actor, ['admin', 'risk_manager']);
        const coiId = decodeURIComponent(coiVerifyMatch[1]);
        const existing = (store.getState().cois || []).find((c) => c.id === coiId);
        if (existing) assertEntityAccess(actor, existing.entityId);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => verifyAndSealCoi(st, coiId, actor, { asOfDate: body.asOfDate }));
        await emitDomainEvent('coi.verified', {
          coiId: result.coi.id,
          vendorId: result.coi.vendorId,
          entityId: result.coi.entityId,
          kid: result.cert.kid,
        });
        return sendJson(res, 200, result);
      }

      // AP Payment Release Gate
      if ((method === 'GET' || method === 'POST') && pathname === '/api/gate/payment-check') {
        requireRole(actor, ['admin', 'risk_manager', 'ap_finance', 'procurement', 'auditor']);
        const params =
          method === 'POST'
            ? await readJsonBody(req)
            : {
                vendorId: parsedUrl.searchParams.get('vendorId'),
                invoiceId: parsedUrl.searchParams.get('invoiceId') || undefined,
                amountCents: parsedUrl.searchParams.get('amountCents')
                  ? Number(parsedUrl.searchParams.get('amountCents'))
                  : 0,
                requireVerifiedSeal: parsedUrl.searchParams.get('requireVerifiedSeal') === 'true',
                asOfDate: parsedUrl.searchParams.get('asOfDate') || undefined,
              };
        const vendor = (store.getState().vendors || []).find((v) => v.id === params.vendorId);
        if (vendor) assertEntityAccess(actor, vendor.entityId);
        const gate = store.mutate((st) => evaluatePaymentGate(st, params, actor));
        return sendJson(res, 200, gate);
      }

      // Global AP Freeze
      if (method === 'POST' && pathname === '/api/governance/ap-freeze') {
        requireRole(actor, ['admin', 'risk_manager']);
        const body = await readJsonBody(req);
        const status = store.mutate((st) => setGlobalApFreeze(st, body.freeze, body.reason, actor));
        await emitDomainEvent('governance.ap_freeze', status);
        return sendJson(res, 200, status);
      }

      // Waivers (Dual-Control SoD)
      if (method === 'GET' && pathname === '/api/waivers') {
        const entityId = parsedUrl.searchParams.get('entityId') || undefined;
        if (entityId) assertEntityAccess(actor, entityId);
        const waivers = (store.getState().waivers || []).filter((w) => {
          if (entityId && w.entityId !== entityId) return false;
          if (actor.entityIds && actor.entityIds.length > 0 && !actor.entityIds.includes(w.entityId)) return false;
          return true;
        });
        return sendJson(res, 200, { waivers });
      }
      if (method === 'POST' && pathname === '/api/waivers') {
        requireRole(actor, ['admin', 'risk_manager', 'procurement']);
        const body = await readJsonBody(req);
        const vendor = (store.getState().vendors || []).find((v) => v.id === body.vendorId);
        if (vendor) assertEntityAccess(actor, vendor.entityId);
        const waiver = store.mutate((st) => requestWaiver(st, body, actor));
        await emitDomainEvent('waiver.requested', { waiverId: waiver.id, vendorId: waiver.vendorId, entityId: waiver.entityId });
        return sendJson(res, 201, { waiver });
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        requireRole(actor, ['admin', 'risk_manager']);
        const waiverId = decodeURIComponent(waiverApproveMatch[1]);
        const existing = (store.getState().waivers || []).find((w) => w.id === waiverId);
        if (existing) assertEntityAccess(actor, existing.entityId);
        const result = store.mutate((st) => approveWaiver(st, waiverId, actor));
        await emitDomainEvent('waiver.approved', {
          waiverId: result.waiver.id,
          vendorId: result.waiver.vendorId,
          entityId: result.waiver.entityId,
        });
        return sendJson(res, 200, result);
      }

      const waiverRevokeMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && waiverRevokeMatch) {
        requireRole(actor, ['admin', 'risk_manager']);
        const waiverId = decodeURIComponent(waiverRevokeMatch[1]);
        const body = await readJsonBody(req);
        const waiver = store.mutate((st) => revokeWaiver(st, waiverId, actor, body.reason));
        return sendJson(res, 200, { waiver });
      }

      // Radar Sweep
      if (method === 'POST' && pathname === '/api/radar/sweep') {
        requireRole(actor, ['admin', 'risk_manager']);
        const body = await readJsonBody(req);
        if (body.entityId) assertEntityAccess(actor, body.entityId);
        const record = store.mutate((st) => runRadarSweep(st, body, actor));
        await emitDomainEvent('radar.sweep_completed', {
          radarId: record.id,
          entityId: record.entityId,
          complianceRateBps: record.summary.complianceRateBps,
        });
        return sendJson(res, 200, { radar: record });
      }
      if (method === 'GET' && pathname === '/api/radar/history') {
        return sendJson(res, 200, { history: store.getState().radarHistory || [] });
      }

      // Broker Portal Admin Management
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requireRole(actor, ['admin', 'risk_manager', 'procurement', 'auditor']);
        const invites = (store.getState().brokerInvites || [])
          .filter((i) => !(actor.entityIds && actor.entityIds.length > 0 && !actor.entityIds.includes(i.entityId)))
          .map((i) => ({
            id: i.id,
            vendorId: i.vendorId,
            entityId: i.entityId,
            brokerName: i.brokerName,
            brokerEmail: i.brokerEmail,
            active: i.active,
            expiresAt: i.expiresAt,
            createdAt: i.createdAt,
            issuedTokenCount: (i.issuedJtis || []).length,
          }));
        return sendJson(res, 200, { invites });
      }
      if (method === 'POST' && pathname === '/api/portal/invites') {
        requireRole(actor, ['admin', 'risk_manager', 'procurement']);
        const body = await readJsonBody(req);
        const vendor = (store.getState().vendors || []).find((v) => v.id === body.vendorId);
        if (vendor) assertEntityAccess(actor, vendor.entityId);
        const invite = store.mutate((st) => createBrokerInvite(st, body, actor));
        return sendJson(res, 201, { invite });
      }
      if (method === 'POST' && pathname === '/api/portal/revoke') {
        requireRole(actor, ['admin', 'risk_manager']);
        const body = await readJsonBody(req);
        const resRevoke = store.mutate((st) => revokeBrokerToken(st, body.jti, actor, body.inviteId));
        return sendJson(res, 200, resRevoke);
      }

      // AES-256-GCM ACORD 25 Vault
      if (method === 'GET' && pathname === '/api/vault/artifacts') {
        const entityId = parsedUrl.searchParams.get('entityId') || undefined;
        if (entityId) assertEntityAccess(actor, entityId);
        const vendorId = parsedUrl.searchParams.get('vendorId') || undefined;
        return sendJson(res, 200, {
          activeKekId: store.getState().vault ? store.getState().vault.activeKekId : 'kek_v1',
          artifacts: listVaultArtifacts(store.getState(), { entityId, entityIds: actor.entityIds, vendorId }),
        });
      }
      if (method === 'POST' && pathname === '/api/vault/artifacts') {
        requireRole(actor, ['admin', 'risk_manager', 'procurement']);
        const body = await readJsonBody(req);
        assertEntityAccess(actor, body.entityId);
        const artifact = store.mutate((st) => storeVaultArtifact(st, body, actor));
        return sendJson(res, 201, { artifact });
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        requireRole(actor, ['admin', 'risk_manager', 'auditor']);
        const artifactId = decodeURIComponent(vaultDecryptMatch[1]);
        const target = ((store.getState().vault && store.getState().vault.artifacts) || []).find((a) => a.id === artifactId);
        if (target) assertEntityAccess(actor, target.entityId);
        const body = await readJsonBody(req);
        const decrypted = store.mutate((st) => decryptVaultArtifact(st, artifactId, actor, body.reason));
        return sendJson(res, 200, { artifact: decrypted });
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        requireRole(actor, ['admin', 'risk_manager']);
        const artifactId = decodeURIComponent(vaultHoldMatch[1]);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => setLegalHold(st, artifactId, body.legalHold, actor, body.reason));
        return sendJson(res, 200, { artifact: updated });
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        requireRole(actor, ['admin', 'risk_manager']);
        const artifactId = decodeURIComponent(vaultShredMatch[1]);
        const body = await readJsonBody(req);
        const shredded = store.mutate((st) => shredVaultArtifact(st, artifactId, actor, body.reason));
        return sendJson(res, 200, { artifact: shredded });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        requireRole(actor, ['admin']);
        const result = store.mutate((st) => rotateVaultKek(st, actor));
        return sendJson(res, 200, result);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireRole(actor, ['admin', 'risk_manager', 'auditor']);
        const st = store.getState();
        return sendJson(res, 200, {
          webhooks: (st.webhooks || []).map((w) => ({
            id: w.id,
            url: w.url,
            events: w.events,
            entityId: w.entityId,
            active: w.active,
            hasPreviousSecret: Boolean(w.previousSecret),
            createdAt: w.createdAt,
            rotatedAt: w.rotatedAt,
          })),
          deliveries: (st.webhookDeliveries || []).slice(-30).reverse(),
        });
      }
      if (method === 'POST' && pathname === '/api/webhooks') {
        requireRole(actor, ['admin', 'risk_manager']);
        const body = await readJsonBody(req);
        const wh = store.mutate((st) =>
          registerWebhook(st, body, actor, { allowLocalhost: allowLocalhostWebhooks })
        );
        return sendJson(res, 201, { webhook: wh });
      }
      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        requireRole(actor, ['admin', 'risk_manager']);
        const webhookId = decodeURIComponent(whRotateMatch[1]);
        const rotated = store.mutate((st) => rotateWebhookSecret(st, webhookId, actor));
        return sendJson(res, 200, rotated);
      }
      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requireRole(actor, ['admin', 'risk_manager']);
        const deliveryId = decodeURIComponent(whReplayMatch[1]);
        const replayed = await replayDelivery(store.getState(), deliveryId, actor, {
          allowLocalhost: allowLocalhostWebhooks,
        });
        store.persist();
        return sendJson(res, 200, { delivery: replayed });
      }

      // API Keys & Ed25519 JWKS Rotation
      if (method === 'GET' && pathname === '/api/keys') {
        requireRole(actor, ['admin']);
        return sendJson(res, 200, {
          keys: (store.getState().apiKeys || []).map((k) => ({
            id: k.id,
            name: k.name,
            role: k.role,
            entityIds: k.entityIds,
            prefix: k.prefix,
            active: k.active,
            createdAt: k.createdAt,
          })),
        });
      }
      if (method === 'POST' && pathname === '/api/keys') {
        requireRole(actor, ['admin']);
        const body = await readJsonBody(req);
        const role = String(body.role || '').trim();
        if (!ROLE_PREFIX[role]) {
          return sendJson(res, 422, { error: `Invalid role: ${role}`, code: 'INVALID_ROLE' });
        }
        const rawKey = `${ROLE_PREFIX[role]}${crypto.randomBytes(16).toString('hex')}`;
        const keyRecord = {
          id: `key_${crypto.randomBytes(4).toString('hex')}`,
          name: String(body.name || `${role} key`).trim(),
          role,
          entityIds: Array.isArray(body.entityIds) ? body.entityIds : [],
          prefix: rawKey.slice(0, 12),
          keyHash: hashApiKey(rawKey),
          active: true,
          createdAt: new Date().toISOString(),
        };
        store.mutate((st) => {
          st.apiKeys.push(keyRecord);
          appendAudit(st, {
            action: 'api_key.created',
            actor,
            targetId: keyRecord.id,
            details: { role: keyRecord.role, entityIds: keyRecord.entityIds },
          });
        });
        return sendJson(res, 201, {
          key: {
            id: keyRecord.id,
            name: keyRecord.name,
            role: keyRecord.role,
            entityIds: keyRecord.entityIds,
            rawKey,
          },
        });
      }
      if (method === 'POST' && pathname === '/api/security/rotate-signing-key') {
        requireRole(actor, ['admin']);
        const rotated = store.mutate((st) => rotateSigningKeys(st, actor));
        return sendJson(res, 200, rotated);
      }

      // Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        requireRole(actor, ['admin', 'risk_manager', 'auditor']);
        const st = store.getState();
        return sendJson(res, 200, {
          verification: verifyAuditChain(st.auditLog || []),
          entries: (st.auditLog || []).slice(-100).reverse(),
        });
      }

      // Exports (Raw UTF-8 BOM CSVs + A4 HTML Pack)
      if (method === 'GET' && pathname === '/api/exports/compliance.csv') {
        const entityId = parsedUrl.searchParams.get('entityId') || undefined;
        if (entityId) assertEntityAccess(actor, entityId);
        const buf = exportComplianceCsv(store.getState(), { entityId, entityIds: actor.entityIds });
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="coiforge-compliance-matrix.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/expiries.csv') {
        const entityId = parsedUrl.searchParams.get('entityId') || undefined;
        if (entityId) assertEntityAccess(actor, entityId);
        const buf = exportExpiryRadarCsv(store.getState(), { entityId, entityIds: actor.entityIds });
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="coiforge-expiry-radar.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        requireRole(actor, ['admin', 'risk_manager', 'auditor']);
        const entityId = parsedUrl.searchParams.get('entityId') || undefined;
        if (entityId) assertEntityAccess(actor, entityId);
        const buf = exportAuditCsv(store.getState(), { entityId, entityIds: actor.entityIds });
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="coiforge-audit-chain.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/compliance-pack.html') {
        const entityId = parsedUrl.searchParams.get('entityId') || undefined;
        if (entityId) assertEntityAccess(actor, entityId);
        const html = renderA4CompliancePackHtml(store.getState(), { entityId, entityIds: actor.entityIds });
        return sendBuffer(res, 200, Buffer.from(html, 'utf8'), 'text/html; charset=utf-8');
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err && Number.isInteger(err.status) ? err.status : 500;
      return sendJson(res, status, {
        error: err ? err.message : 'Internal server error',
        code: (err && err.code) || 'INTERNAL_ERROR',
        details: err && err.details ? err.details : undefined,
      });
    }
  });

  server.store = store;
  server.sseHub = sseHub;
  server.shutdown = () =>
    new Promise((resolve) => {
      sseHub.closeAll();
      server.close(() => resolve());
    });

  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4740);
  const dataFile = process.env.COIFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'coiforge-state.json');
  const srv = createServer({
    dataFile,
    allowLocalhostWebhooks: process.env.COIFORGE_ALLOW_LOCALHOST_WEBHOOKS === 'true',
  });
  srv.listen(port, () => {
    console.log(`COIForge running on http://localhost:${port}`);
  });
}

module.exports = { createServer };
