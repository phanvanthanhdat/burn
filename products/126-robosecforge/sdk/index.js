'use strict';

const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const {
  ISO15066_BODY_LIMITS,
  validateRobotCellId,
  validateNotifiedBodyId,
  validateSafetyPlcId,
  calculateRoboticsSafetyEnvelope,
} = require('../src/robosec-engine');

class RoboSecForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:4126').replace(/\/+$/, '');
    this.apiKey = options.apiKey || '';
  }

  async request(method, route, body) {
    const headers = { Accept: 'application/json' };
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${this.baseUrl}${route}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = { raw: text };
    }
    return { status: res.status, ok: res.ok, json, raw: text };
  }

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
  getOverview() {
    return this.request('GET', '/api/overview');
  }
  getJwks() {
    return this.request('GET', '/.well-known/jwks.json');
  }
  calculateSafetyEnvelope(payload) {
    return this.request('POST', '/api/engineering/safety-envelope', payload);
  }
  listCells() {
    return this.request('GET', '/api/cells');
  }
  createCell(payload) {
    return this.request('POST', '/api/cells', payload);
  }
  certifyCell(cellId, payload) {
    return this.request('POST', `/api/cells/${encodeURIComponent(cellId)}/certify`, payload);
  }
  checkCellGate(cellId) {
    return this.request('GET', `/api/cells/${encodeURIComponent(cellId)}/gate`);
  }
  listControls(cellId) {
    const q = cellId ? `?cellId=${encodeURIComponent(cellId)}` : '';
    return this.request('GET', `/api/controls${q}`);
  }
  updateControl(controlId, payload) {
    return this.request('PATCH', `/api/controls/${encodeURIComponent(controlId)}`, payload);
  }
  listSafetyAssets(cellId) {
    const q = cellId ? `?cellId=${encodeURIComponent(cellId)}` : '';
    return this.request('GET', `/api/safety-assets${q}`);
  }
  createSafetyAsset(payload) {
    return this.request('POST', '/api/safety-assets', payload);
  }
  approveSafetyAsset(assetId, payload) {
    return this.request('POST', `/api/safety-assets/${encodeURIComponent(assetId)}/approve`, payload);
  }
  listAudits(cellId) {
    const q = cellId ? `?cellId=${encodeURIComponent(cellId)}` : '';
    return this.request('GET', `/api/audits${q}`);
  }
  createAudit(payload) {
    return this.request('POST', '/api/audits', payload);
  }
  approveAudit(auditId, payload) {
    return this.request('POST', `/api/audits/${encodeURIComponent(auditId)}/approve`, payload);
  }
  listFirmwareReleases(cellId) {
    const q = cellId ? `?cellId=${encodeURIComponent(cellId)}` : '';
    return this.request('GET', `/api/firmware-releases${q}`);
  }
  createFirmwareRelease(payload) {
    return this.request('POST', '/api/firmware-releases', payload);
  }
  approveFirmwareRelease(releaseId, payload) {
    return this.request('POST', `/api/firmware-releases/${encodeURIComponent(releaseId)}/approve`, payload);
  }
  listIncidents(cellId) {
    const q = cellId ? `?cellId=${encodeURIComponent(cellId)}` : '';
    return this.request('GET', `/api/incidents${q}`);
  }
  openIncident(payload) {
    return this.request('POST', '/api/incidents', payload);
  }
  closeIncident(incidentId, payload) {
    return this.request('POST', `/api/incidents/${encodeURIComponent(incidentId)}/close`, payload);
  }
  listVendors(cellId) {
    const q = cellId ? `?cellId=${encodeURIComponent(cellId)}` : '';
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
  requestWaiver(payload) {
    return this.request('POST', '/api/waivers', payload);
  }
  approveWaiver(waiverId, payload) {
    return this.request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/approve`, payload);
  }
  setGlobalFreeze(freeze, reason) {
    return this.request('POST', '/api/governance/freeze', { freeze: Boolean(freeze), reason });
  }
  runRadar() {
    return this.request('POST', '/api/radar/run', {});
  }
  rotateSigningKey() {
    return this.request('POST', '/api/keys/rotate', {});
  }
  listApiKeys() {
    return this.request('GET', '/api/admin/api-keys');
  }
  createApiKey(payload) {
    return this.request('POST', '/api/admin/api-keys', payload);
  }
  revokeApiKey(keyId) {
    return this.request('POST', `/api/admin/api-keys/${encodeURIComponent(keyId)}/revoke`, {});
  }
  listVault() {
    return this.request('GET', '/api/vault');
  }
  sealVaultDocument(payload) {
    return this.request('POST', '/api/vault', payload);
  }
  decryptVaultDocument(recordId) {
    return this.request('POST', `/api/vault/${encodeURIComponent(recordId)}/decrypt`, {});
  }
  rotateVaultKek() {
    return this.request('POST', '/api/vault/rotate-kek', {});
  }
  setVaultLegalHold(recordId, hold, reason) {
    return this.request('POST', `/api/vault/${encodeURIComponent(recordId)}/legal-hold`, { hold: Boolean(hold), reason });
  }
  shredVaultDocument(recordId, options = {}) {
    return this.request('POST', `/api/vault/${encodeURIComponent(recordId)}/shred`, options);
  }
  listPortalInvites() {
    return this.request('GET', '/api/portal/invites');
  }
  createPortalInvite(payload) {
    return this.request('POST', '/api/portal/invites', payload);
  }
  revokePortalJti(jti) {
    return this.request('POST', '/api/portal/revoke-jti', { jti });
  }
  listWebhooks() {
    return this.request('GET', '/api/webhooks');
  }
  createWebhook(payload) {
    return this.request('POST', '/api/webhooks', payload);
  }
  rotateWebhookSecret(webhookId) {
    return this.request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/rotate`, {});
  }
  replayWebhookDelivery(deliveryId) {
    return this.request('POST', `/api/webhooks/deliveries/${encodeURIComponent(deliveryId)}/replay`, {});
  }
  getAuditLog() {
    return this.request('GET', '/api/audit-log');
  }
  getDossier(cellId) {
    const q = cellId ? `?cellId=${encodeURIComponent(cellId)}` : '';
    return this.request('GET', `/api/exports/dossier.json${q}`);
  }
  getDossierHtml(cellId) {
    const q = cellId ? `?cellId=${encodeURIComponent(cellId)}` : '';
    return this.request('GET', `/api/exports/dossier.html${q}`);
  }
}

// 8 Offline Ed25519 Certificate Verifiers
function verifyCellCeDocCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'RBCE1', jwks);
}
function verifySafetyPlcCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'RBPL1', jwks);
}
function verifySafetyAuditCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'RBAU1', jwks);
}
function verifyFirmwareReleaseCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'RBFW1', jwks);
}
function verifyIncidentClosureCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'RBIN1', jwks);
}
function verifyRobotVendorCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'RBVN1', jwks);
}
function verifyMachineryWaiverCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'RBWA1', jwks);
}
function verifyPostureRadarCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'RBPR1', jwks);
}

// Express Middleware: Robot Cell / AMR Commissioning & CE-DoC Gate (HTTP 200 / 451 / 423)
function requireRobotCellCleared(options = {}) {
  const client = options.client || new RoboSecForgeClient(options);
  const resolveCellId =
    typeof options.getCellId === 'function'
      ? options.getCellId
      : (req) =>
          (req.params && req.params.cellId) ||
          (req.headers && req.headers['x-robot-cell-id']) ||
          options.cellId;

  return async function robotCellGateMiddleware(req, res, next) {
    try {
      const cellId = resolveCellId(req);
      if (!cellId) {
        return res.status(400).json({ error: 'MISSING_CELL_ID', message: 'Robot cellId is required' });
      }
      const result = await client.checkCellGate(cellId);
      req.roboSecGate = result.json;
      if (result.status === 200 && result.json && result.json.status === 'PASS') {
        return next();
      }
      const code = result.status === 423 ? 423 : 451;
      return res.status(code).json({
        error: code === 423 ? 'PLANT_SAFETY_FROZEN' : 'ROBOT_CELL_GATE_BLOCKED',
        gate: result.json,
      });
    } catch (err) {
      return res.status(503).json({ error: 'ROBOSECFORGE_UNREACHABLE', message: err.message });
    }
  };
}

// Express Middleware: Dual-Secret HMAC-SHA256 Webhook Verifier (HTTP 200 / 401)
function roboSecForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxSkewSeconds = options.maxSkewSeconds || 300;
  return function verifyRoboSecWebhook(req, res, next) {
    const rawBody =
      typeof req.rawBody === 'string'
        ? req.rawBody
        : Buffer.isBuffer(req.rawBody)
          ? req.rawBody.toString('utf8')
          : typeof req.body === 'string'
            ? req.body
            : JSON.stringify(req.body || {});
    const sig = req.headers['x-robosecforge-signature'];
    const ts = req.headers['x-robosecforge-timestamp'];
    const check = verifyWebhookSignature(rawBody, sig, ts, secrets, maxSkewSeconds);
    if (!check.valid) {
      return res.status(401).json({ error: 'INVALID_WEBHOOK_SIGNATURE', reason: check.reason });
    }
    req.roboSecWebhookVerified = check;
    return next();
  };
}

module.exports = {
  RoboSecForgeClient,
  ISO15066_BODY_LIMITS,
  verifyCertificateWithJwks,
  verifyCellCeDocCert,
  verifySafetyPlcCert,
  verifySafetyAuditCert,
  verifyFirmwareReleaseCert,
  verifyIncidentClosureCert,
  verifyRobotVendorCert,
  verifyMachineryWaiverCert,
  verifyPostureRadarCert,
  requireRobotCellCleared,
  roboSecForgeWebhookMiddleware,
  validateRobotCellId,
  validateNotifiedBodyId,
  validateSafetyPlcId,
  calculateRoboticsSafetyEnvelope,
};
