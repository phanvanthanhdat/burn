'use strict';

const { verifyEd25519Certificate } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');

class BCPForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3737').replace(/\/+$/, '');
    this.apiKey = options.apiKey || '';
    this.timeoutMs = Number(options.timeoutMs) || 8000;
  }

  async _request(method, routePath, options = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    const headers = {
      ...(this.apiKey ? { 'X-API-Key': this.apiKey } : {}),
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {})
    };
    try {
      const res = await fetch(`${this.baseUrl}${routePath}`, {
        method,
        headers,
        body: options.body ? JSON.stringify(options.body) : undefined,
        signal: controller.signal
      });
      // Use arrayBuffer -> Buffer.toString('utf8') so UTF-8 BOM (0xEF 0xBB 0xBF) is preserved on CSV exports
      const rawBuf = Buffer.from(await res.arrayBuffer());
      const rawText = rawBuf.toString('utf8');
      if (options.raw) {
        if (!res.ok) {
          const err = new Error(`BCPForge HTTP ${res.status}: ${rawText}`);
          err.statusCode = res.status;
          throw err;
        }
        return rawText;
      }
      let data = {};
      try { data = JSON.parse(rawText); } catch { data = { raw: rawText }; }
      if (!res.ok) {
        const err = new Error(data.message || data.error || `BCPForge HTTP ${res.status}`);
        err.statusCode = res.status;
        err.code = data.error;
        err.payload = data;
        throw err;
      }
      return data;
    } finally {
      clearTimeout(timer);
    }
  }

  health() { return this._request('GET', '/health'); }
  getJwks() { return this._request('GET', '/.well-known/jwks.json'); }
  getPublicPosture() { return this._request('GET', '/api/public/posture'); }
  getDashboard() { return this._request('GET', '/api/dashboard'); }
  listServices() { return this._request('GET', '/api/services'); }
  createService(body) { return this._request('POST', '/api/services', { body }); }
  getServiceReadiness(serviceId) { return this._request('GET', `/api/services/${encodeURIComponent(serviceId)}/readiness`); }
  createRunbook(body) { return this._request('POST', '/api/runbooks', { body }); }
  listDrills(serviceId) { return this._request('GET', serviceId ? `/api/drills?serviceId=${encodeURIComponent(serviceId)}` : '/api/drills'); }
  createDrill(body) { return this._request('POST', '/api/drills', { body }); }
  startDrill(drillId, body = {}) { return this._request('POST', `/api/drills/${encodeURIComponent(drillId)}/start`, { body }); }
  updateDrillStep(drillId, stepId, body) { return this._request('POST', `/api/drills/${encodeURIComponent(drillId)}/steps/${encodeURIComponent(stepId)}`, { body }); }
  finishDrill(drillId, body = {}) { return this._request('POST', `/api/drills/${encodeURIComponent(drillId)}/finish`, { body }); }
  certifyDrill(drillId, body) { return this._request('POST', `/api/drills/${encodeURIComponent(drillId)}/certify`, { body }); }
  issuePortalLink(drillId, body) { return this._request('POST', `/api/drills/${encodeURIComponent(drillId)}/portal-link`, { body }); }
  revokePortalLink(jti) { return this._request('POST', '/api/portal/revoke', { body: { jti } }); }
  listRestores(serviceId) { return this._request('GET', serviceId ? `/api/restores?serviceId=${encodeURIComponent(serviceId)}` : '/api/restores'); }
  logRestore(body) { return this._request('POST', '/api/restores', { body }); }
  certifyRestore(restoreId, body) { return this._request('POST', `/api/restores/${encodeURIComponent(restoreId)}/certify`, { body }); }
  decryptVaultItem(vaultItemId) { return this._request('GET', `/api/vault/${encodeURIComponent(vaultItemId)}/decrypt`); }
  rotateVaultKey() { return this._request('POST', '/api/vault/rotate-key', { body: {} }); }
  createActionItem(body) { return this._request('POST', '/api/actions', { body }); }
  updateActionItem(actionId, body) { return this._request('PATCH', `/api/actions/${encodeURIComponent(actionId)}`, { body }); }
  createWaiver(body) { return this._request('POST', '/api/waivers', { body }); }
  runGovernanceSweep(body = {}) { return this._request('POST', '/api/governance/sweep', { body }); }
  issuePostureCertificate(body = {}) { return this._request('POST', '/api/certificates/posture', { body }); }
  verifyAuditChain() { return this._request('GET', '/api/audit/verify'); }
  exportCsv(kind = 'services') { return this._request('GET', `/api/exports/${encodeURIComponent(kind)}.csv`, { raw: true }); }
  exportEvidencePackHtml() { return this._request('GET', '/api/exports/evidence-pack.html', { raw: true }); }
  exportForensicBundle() { return this._request('GET', '/api/exports/forensic-bundle.json'); }
}

function verifyDrillCertificateOffline(certString, jwks) {
  return verifyEd25519Certificate(certString, jwks, 'BCFD1');
}

function verifyRestoreCertificateOffline(certString, jwks) {
  return verifyEd25519Certificate(certString, jwks, 'BCFR1');
}

function verifyPostureCertificateOffline(certString, jwks) {
  return verifyEd25519Certificate(certString, jwks, 'BCFS1');
}

function requireServiceReadiness(client, options = {}) {
  const minScore = Number.isFinite(Number(options.minScore)) ? Number(options.minScore) : 80;
  const requireFreshDrill = options.requireFreshDrill !== false;
  const requireFreshRestore = options.requireFreshRestore !== false;

  return async function bcpForgeReadinessGate(req, res, next) {
    try {
      const serviceId = options.serviceId || (req.headers && req.headers['x-bcpforge-service-id']);
      if (!serviceId) {
        res.status(400).json({ error: 'SERVICE_ID_REQUIRED', message: 'Missing serviceId for BCDR readiness gate' });
        return;
      }
      const { readiness } = await client.getServiceReadiness(serviceId);
      const reasons = [];
      if (readiness.score < minScore) reasons.push(`SCORE_BELOW_MIN(${readiness.score}<${minScore})`);
      if (requireFreshDrill && !readiness.drillFresh) reasons.push('DRILL_CADENCE_OVERDUE');
      if (requireFreshRestore && !readiness.restoreFresh) reasons.push('RESTORE_CADENCE_OVERDUE');
      if (reasons.length > 0) {
        res.status(503).json({
          error: 'BCDR_READINESS_GATE_BLOCKED',
          serviceId,
          score: readiness.score,
          reasons,
          blockers: readiness.blockers
        });
        return;
      }
      req.bcdrReadiness = readiness;
      next();
    } catch (err) {
      res.status(503).json({ error: 'BCDR_GATE_ERROR', message: err.message });
    }
  };
}

function bcpForgeWebhookMiddleware(options = {}) {
  const secret = options.secret || '';
  const toleranceSec = Number(options.toleranceSec) || 300;
  return function verifyBcpForgeWebhook(req, res, next) {
    const rawBody = req.rawBody !== undefined
      ? req.rawBody
      : (typeof req.body === 'string' || Buffer.isBuffer(req.body) ? req.body : JSON.stringify(req.body || {}));
    const check = verifyWebhookSignature(rawBody, req.headers || {}, secret, toleranceSec);
    if (!check.valid) {
      res.status(401).json({ error: 'INVALID_WEBHOOK_SIGNATURE', reason: check.reason });
      return;
    }
    req.bcpForgeWebhook = check;
    next();
  };
}

module.exports = {
  BCPForgeClient,
  verifyDrillCertificateOffline,
  verifyRestoreCertificateOffline,
  verifyPostureCertificateOffline,
  verifyWebhookSignature,
  requireServiceReadiness,
  bcpForgeWebhookMiddleware
};
