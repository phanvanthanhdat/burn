'use strict';

const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const {
  validateUl9540aReportId,
  validateInterconnectionId,
  validateAhjPermitId,
  calculateNfpa855EngineeringProfile,
} = require('../src/bess-engine');

class BESSForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:4125').replace(/\/+$/, '');
    this.apiKey = options.apiKey || '';
    this.timeoutMs = Number.isFinite(Number(options.timeoutMs)) ? Math.max(100, Number(options.timeoutMs)) : 10000;
  }

  async request(method, route, body, extraHeaders = {}) {
    const headers = { Accept: 'application/json', ...extraHeaders };
    if (this.apiKey && !headers.Authorization) headers['X-API-Key'] = this.apiKey;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await fetch(`${this.baseUrl}${route}`, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });
      const text = await res.text();
      let json = null;
      try {
        json = JSON.parse(text);
      } catch {
        json = { raw: text };
      }
      return { status: res.status, ok: res.ok, headers: res.headers, json, raw: text };
    } finally {
      clearTimeout(timer);
    }
  }

  // Health, Discovery & Telemetry
  getHealth() {
    return this.request('GET', '/health');
  }
  getLivez() {
    return this.request('GET', '/livez');
  }
  getReadyz() {
    return this.request('GET', '/readyz');
  }
  getOpenApi() {
    return this.request('GET', '/api/openapi.json');
  }
  getPublicPosture() {
    return this.request('GET', '/api/public/posture');
  }
  getMetrics() {
    return this.request('GET', '/metrics', undefined, { Accept: 'text/plain' });
  }
  getOverview() {
    return this.request('GET', '/api/overview');
  }
  getJwks() {
    return this.request('GET', '/.well-known/jwks.json');
  }

  // Sites & Emergency Quarantine
  listSites() {
    return this.request('GET', '/api/sites');
  }
  createSite(payload) {
    return this.request('POST', '/api/sites', payload);
  }
  certifySite(siteId, payload) {
    return this.request('POST', `/api/sites/${encodeURIComponent(siteId)}/certify`, payload);
  }
  checkSiteGate(siteId) {
    return this.request('GET', `/api/sites/${encodeURIComponent(siteId)}/gate`);
  }
  quarantineSite(siteId, payload) {
    return this.request('POST', `/api/sites/${encodeURIComponent(siteId)}/quarantine`, payload);
  }
  releaseSiteQuarantine(siteId, payload) {
    return this.request('POST', `/api/sites/${encodeURIComponent(siteId)}/release-quarantine`, payload);
  }
  calculateNfpa855(payload) {
    return this.request('POST', '/api/calculators/nfpa855', payload);
  }

  // Controls
  listControls(siteId) {
    const q = siteId ? `?siteId=${encodeURIComponent(siteId)}` : '';
    return this.request('GET', `/api/controls${q}`);
  }
  updateControl(controlId, payload) {
    return this.request('PATCH', `/api/controls/${encodeURIComponent(controlId)}`, payload);
  }

  // Battery Blocks & Inverters
  listBessUnits(siteId) {
    const q = siteId ? `?siteId=${encodeURIComponent(siteId)}` : '';
    return this.request('GET', `/api/bess-units${q}`);
  }
  createBessUnit(payload) {
    return this.request('POST', '/api/bess-units', payload);
  }
  approveBessUnit(unitId, payload) {
    return this.request('POST', `/api/bess-units/${encodeURIComponent(unitId)}/approve`, payload);
  }

  // AHJ Audits
  listAudits(siteId) {
    const q = siteId ? `?siteId=${encodeURIComponent(siteId)}` : '';
    return this.request('GET', `/api/audits${q}`);
  }
  createAudit(payload) {
    return this.request('POST', '/api/audits', payload);
  }
  approveAudit(auditId, payload) {
    return this.request('POST', `/api/audits/${encodeURIComponent(auditId)}/approve`, payload);
  }

  // Signed OTA & Thermal Safety Interlocks
  listFirmwareInterlocks(siteId) {
    const q = siteId ? `?siteId=${encodeURIComponent(siteId)}` : '';
    return this.request('GET', `/api/firmware-interlocks${q}`);
  }
  createFirmwareInterlock(payload) {
    return this.request('POST', '/api/firmware-interlocks', payload);
  }
  approveFirmwareInterlock(recordId, payload) {
    return this.request('POST', `/api/firmware-interlocks/${encodeURIComponent(recordId)}/approve`, payload);
  }

  // Incidents
  listIncidents(siteId) {
    const q = siteId ? `?siteId=${encodeURIComponent(siteId)}` : '';
    return this.request('GET', `/api/incidents${q}`);
  }
  createIncident(payload) {
    return this.request('POST', '/api/incidents', payload);
  }
  closeIncident(incidentId, payload) {
    return this.request('POST', `/api/incidents/${encodeURIComponent(incidentId)}/close`, payload);
  }

  // Vendors & Waivers
  listVendors(siteId) {
    const q = siteId ? `?siteId=${encodeURIComponent(siteId)}` : '';
    return this.request('GET', `/api/vendors${q}`);
  }
  createVendor(payload) {
    return this.request('POST', '/api/vendors', payload);
  }
  approveVendor(vendorId, payload) {
    return this.request('POST', `/api/vendors/${encodeURIComponent(vendorId)}/approve`, payload);
  }
  listWaivers() {
    return this.request('GET', '/api/waivers');
  }
  createWaiver(payload) {
    return this.request('POST', '/api/waivers', payload);
  }
  approveWaiver(waiverId, payload) {
    return this.request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/approve`, payload);
  }

  // Governance, Radar & JWKS Rotation
  freezeGlobal(reason) {
    return this.request('POST', '/api/governance/freeze', { reason });
  }
  unfreezeGlobal() {
    return this.request('POST', '/api/governance/unfreeze', {});
  }
  runRadar(force = false) {
    return this.request('POST', '/api/radar/run', { force: Boolean(force) });
  }
  rotateSigningKey() {
    return this.request('POST', '/api/keys/rotate', {});
  }

  // 10-Year AES-256-GCM AHJ Vault
  listVault(siteId) {
    const q = siteId ? `?siteId=${encodeURIComponent(siteId)}` : '';
    return this.request('GET', `/api/vault${q}`);
  }
  storeVault(payload) {
    return this.request('POST', '/api/vault', payload);
  }
  decryptVault(recordId) {
    return this.request('POST', `/api/vault/${encodeURIComponent(recordId)}/decrypt`, {});
  }
  rotateVaultKek() {
    return this.request('POST', '/api/vault/rotate-kek', {});
  }
  setVaultLegalHold(recordId, legalHold, reason) {
    return this.request('POST', `/api/vault/${encodeURIComponent(recordId)}/legal-hold`, { legalHold, reason });
  }
  shredVault(recordId, overrideRetention = false) {
    return this.request('POST', `/api/vault/${encodeURIComponent(recordId)}/shred`, { overrideRetention });
  }

  // Portal Admin & External Auth
  listPortalInvites() {
    return this.request('GET', '/api/portal/invites');
  }
  createPortalInvite(payload) {
    return this.request('POST', '/api/portal/invites', payload);
  }
  revokePortalInvite(inviteId) {
    return this.request('POST', `/api/portal/invites/${encodeURIComponent(inviteId)}/revoke`, {});
  }
  revokePortalJti(jti) {
    return this.request('POST', '/api/portal/tokens/revoke-jti', { jti });
  }
  portalAuth(inviteId, pin) {
    return this.request('POST', '/api/portal/auth', { inviteId, pin });
  }
  portalView(portalToken) {
    return this.request('GET', '/api/portal/view', undefined, { Authorization: `Bearer ${portalToken}` });
  }

  // Webhooks
  listWebhooks() {
    return this.request('GET', '/api/webhooks');
  }
  createWebhook(payload) {
    return this.request('POST', '/api/webhooks', payload);
  }
  updateWebhook(webhookId, payload) {
    return this.request('PATCH', `/api/webhooks/${encodeURIComponent(webhookId)}`, payload);
  }
  deleteWebhook(webhookId) {
    return this.request('DELETE', `/api/webhooks/${encodeURIComponent(webhookId)}`);
  }
  rotateWebhookSecret(webhookId, graceSeconds = 86400) {
    return this.request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/rotate-secret`, { graceSeconds });
  }
  replayWebhookDelivery(deliveryId) {
    return this.request('POST', `/api/webhooks/deliveries/${encodeURIComponent(deliveryId)}/replay`, {});
  }

  // Admin API Keys
  listApiKeys() {
    return this.request('GET', '/api/admin/api-keys');
  }
  createApiKey(payload) {
    return this.request('POST', '/api/admin/api-keys', payload);
  }
  revokeApiKey(keyId) {
    return this.request('POST', `/api/admin/api-keys/${encodeURIComponent(keyId)}/revoke`, {});
  }

  // Exports, Audit & Certificates
  getDossier(siteId) {
    const q = siteId ? `?siteId=${encodeURIComponent(siteId)}` : '';
    return this.request('GET', `/api/exports/dossier.json${q}`);
  }
  getDossierHtml(siteId) {
    const q = siteId ? `?siteId=${encodeURIComponent(siteId)}` : '';
    return this.request('GET', `/api/exports/dossier.html${q}`, undefined, { Accept: 'text/html' });
  }
  exportCsv(kind, siteId) {
    const map = {
      sites: '/api/exports/sites.csv',
      units: '/api/exports/bess-units.csv',
      'bess-units': '/api/exports/bess-units.csv',
      firmware: '/api/exports/firmware-interlocks.csv',
      'firmware-interlocks': '/api/exports/firmware-interlocks.csv',
      incidents: '/api/exports/incidents.csv',
    };
    const ep = map[kind];
    if (!ep) throw new Error(`Unsupported CSV export kind "${kind}"`);
    const q = siteId ? `?siteId=${encodeURIComponent(siteId)}` : '';
    return this.request('GET', `${ep}${q}`, undefined, { Accept: 'text/csv' });
  }
  getAuditLog() {
    return this.request('GET', '/api/audit');
  }
  verifyAuditChain() {
    return this.request('GET', '/api/audit/verify');
  }
  verifyCertificate(token, prefix = null) {
    return this.request('POST', '/api/certificates/verify', { token, prefix });
  }
}

// 9 Offline Ed25519 Certificate Verifiers
function verifySiteCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'BSST1', jwks);
}
function verifyBessUnitCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'BSUN1', jwks);
}
function verifyBessAuditCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'BSAU1', jwks);
}
function verifyFirmwareInterlockCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'BSFW1', jwks);
}
function verifyIncidentClosureCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'BSIN1', jwks);
}
function verifyBessVendorCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'BSVN1', jwks);
}
function verifyBessWaiverCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'BSWA1', jwks);
}
function verifyPostureRadarCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'BSPR1', jwks);
}
function verifyQuarantineReleaseCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'BSQR1', jwks);
}

// Express Middleware: BESS Utility Energization / Grid Dispatch Gate (HTTP 200 / 451 / 423)
function requireBessSiteCleared(options = {}) {
  const client = options.client || new BESSForgeClient(options);
  const resolveSiteId =
    typeof options.getSiteId === 'function'
      ? options.getSiteId
      : (req) =>
          (req.params && req.params.siteId) ||
          (req.headers && req.headers['x-bess-site-id']) ||
          options.siteId;

  return async function bessSiteGateMiddleware(req, res, next) {
    try {
      const siteId = resolveSiteId(req);
      if (!siteId) {
        return res.status(400).json({ error: 'MISSING_SITE_ID', message: 'BESS siteId is required' });
      }
      const result = await client.checkSiteGate(siteId);
      req.bessGate = result.json;
      if (result.status === 200 && result.json && result.json.status === 'PASS') {
        return next();
      }
      if (result.status === 401 || result.status === 403 || result.status === 404) {
        return res.status(result.status).json(result.json);
      }
      const code = result.status === 423 ? 423 : 451;
      return res.status(code).json({
        error: code === 423 ? 'BESS_EMERGENCY_FROZEN' : 'BESS_ENERGIZATION_GATE_BLOCKED',
        gate: result.json,
      });
    } catch (err) {
      return res.status(503).json({ error: 'BESSFORGE_UNREACHABLE', message: err.message });
    }
  };
}

// Express Middleware: Dual-Secret HMAC-SHA256 Webhook Verifier (HTTP 200 / 401)
function bessForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxSkewSeconds = options.maxSkewSeconds || 300;
  return function verifyBessWebhook(req, res, next) {
    const rawBody =
      typeof req.rawBody === 'string'
        ? req.rawBody
        : Buffer.isBuffer(req.rawBody)
          ? req.rawBody.toString('utf8')
          : typeof req.body === 'string'
            ? req.body
            : JSON.stringify(req.body || {});
    const sig = req.headers['x-bessforge-signature'];
    const ts = req.headers['x-bessforge-timestamp'];
    const check = verifyWebhookSignature(rawBody, sig, ts, secrets, maxSkewSeconds);
    if (!check.valid) {
      return res.status(401).json({ error: 'INVALID_WEBHOOK_SIGNATURE', reason: check.reason });
    }
    req.bessWebhookVerified = check;
    return next();
  };
}

module.exports = {
  BESSForgeClient,
  verifyCertificateWithJwks,
  verifySiteCert,
  verifyBessUnitCert,
  verifyBessAuditCert,
  verifyFirmwareInterlockCert,
  verifyIncidentClosureCert,
  verifyBessVendorCert,
  verifyBessWaiverCert,
  verifyPostureRadarCert,
  verifyQuarantineReleaseCert,
  requireBessSiteCleared,
  bessForgeWebhookMiddleware,
  validateUl9540aReportId,
  validateInterconnectionId,
  validateAhjPermitId,
  calculateNfpa855EngineeringProfile,
};
