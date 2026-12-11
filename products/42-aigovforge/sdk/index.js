'use strict';

const { verifyEd25519Certificate } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');

class AIGovForgeError extends Error {
  constructor(message, status, code, body) {
    super(message);
    this.name = 'AIGovForgeError';
    this.status = status;
    this.code = code;
    this.body = body;
  }
}

class AIGovForgeClient {
  constructor({ baseUrl, apiKey, actorEmail, timeoutMs = 10000 } = {}) {
    if (!baseUrl) throw new Error('AIGovForgeClient requires baseUrl');
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey || '';
    this.actorEmail = actorEmail || '';
    this.timeoutMs = timeoutMs;
  }

  async _request(method, endpoint, { body, headers = {}, rawText = false } = {}) {
    const url = `${this.baseUrl}${endpoint}`;
    const reqHeaders = { ...headers };
    if (this.apiKey && !reqHeaders['X-API-Key'] && !reqHeaders.Authorization) {
      reqHeaders['X-API-Key'] = this.apiKey;
    }
    if (this.actorEmail && !reqHeaders['X-Actor-Email']) {
      reqHeaders['X-Actor-Email'] = this.actorEmail;
    }
    let payload;
    if (body !== undefined) {
      reqHeaders['Content-Type'] = 'application/json';
      payload = JSON.stringify(body);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    let res;
    try {
      res = await fetch(url, {
        method,
        headers: reqHeaders,
        body: payload,
        signal: controller.signal
      });
    } finally {
      clearTimeout(timer);
    }

    // Preserve exact UTF-8 bytes (including UTF-8 BOM 0xEF 0xBB 0xBF on CSV downloads)
    const buf = Buffer.from(await res.arrayBuffer());
    const text = buf.toString('utf8');

    if (!res.ok) {
      let parsed = null;
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = { error: text };
      }
      throw new AIGovForgeError(
        (parsed && parsed.error) || `HTTP ${res.status}`,
        res.status,
        (parsed && parsed.code) || `HTTP_${res.status}`,
        parsed
      );
    }

    if (rawText) return text;
    if (!text) return null;
    try {
      return JSON.parse(text);
    } catch {
      return text;
    }
  }

  health() {
    return this._request('GET', '/health');
  }

  getJwks() {
    return this._request('GET', '/.well-known/jwks.json');
  }

  getSummary() {
    return this._request('GET', '/api/summary');
  }

  classify(input) {
    return this._request('POST', '/api/classify', { body: input });
  }

  listSystems(filters = {}) {
    const qs = new URLSearchParams();
    if (filters.tier) qs.set('tier', filters.tier);
    if (filters.status) qs.set('status', filters.status);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this._request('GET', `/api/systems${suffix}`);
  }

  getSystem(systemId) {
    return this._request('GET', `/api/systems/${encodeURIComponent(systemId)}`);
  }

  registerSystem(input) {
    return this._request('POST', '/api/systems', { body: input });
  }

  updateSystem(systemId, patch) {
    return this._request('PATCH', `/api/systems/${encodeURIComponent(systemId)}`, { body: patch });
  }

  issueConformity(systemId, input = {}) {
    return this._request('POST', `/api/systems/${encodeURIComponent(systemId)}/conformity`, { body: input });
  }

  evaluateDeployGate(systemId, modelVersion) {
    return this._request('POST', '/api/deploy-gate', { body: { systemId, modelVersion } });
  }

  recordEvidence(systemId, input) {
    return this._request('POST', `/api/systems/${encodeURIComponent(systemId)}/evidence`, { body: input });
  }

  decryptEvidence(evidenceId, reason = 'sdk_audit') {
    return this._request('POST', `/api/evidence/${encodeURIComponent(evidenceId)}/decrypt`, { body: { reason } });
  }

  listFrias(systemId) {
    const qs = systemId ? `?systemId=${encodeURIComponent(systemId)}` : '';
    return this._request('GET', `/api/frias${qs}`);
  }

  createFria(input) {
    return this._request('POST', '/api/frias', { body: input });
  }

  approveFria(friaId, input = {}) {
    return this._request('POST', `/api/frias/${encodeURIComponent(friaId)}/approve`, { body: input });
  }

  listShadowAi() {
    return this._request('GET', '/api/shadow-ai');
  }

  registerShadowAi(input) {
    return this._request('POST', '/api/shadow-ai', { body: input });
  }

  decideShadowAi(toolId, input) {
    return this._request('POST', `/api/shadow-ai/${encodeURIComponent(toolId)}/decide`, { body: input });
  }

  reportIncident(input) {
    return this._request('POST', '/api/incidents', { body: input });
  }

  updateIncident(incidentId, patch) {
    return this._request('PATCH', `/api/incidents/${encodeURIComponent(incidentId)}`, { body: patch });
  }

  getCompliance() {
    return this._request('GET', '/api/compliance');
  }

  createPostureSnapshot() {
    return this._request('POST', '/api/compliance/snapshot', { body: {} });
  }

  runSweep(input = {}) {
    return this._request('POST', '/api/sweep', { body: input });
  }

  mintPortal(input = {}) {
    return this._request('POST', '/api/portals', { body: input });
  }

  revokePortal(jti) {
    return this._request('POST', `/api/portals/${encodeURIComponent(jti)}/revoke`, { body: {} });
  }

  verifyAudit() {
    return this._request('GET', '/api/audit/verify');
  }

  rotateEd25519Key() {
    return this._request('POST', '/api/keys/rotate-ed25519', { body: {} });
  }

  rotateVaultKey() {
    return this._request('POST', '/api/keys/rotate-vault', { body: {} });
  }

  createApiKey(input) {
    return this._request('POST', '/api/api-keys', { body: input });
  }

  listWebhooks() {
    return this._request('GET', '/api/webhooks');
  }

  registerWebhook(input) {
    return this._request('POST', '/api/webhooks', { body: input });
  }

  rotateWebhookSecret(webhookId, input = { graceHours: 24 }) {
    return this._request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/rotate-secret`, { body: input });
  }

  testWebhook(webhookId) {
    return this._request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/test`, { body: {} });
  }

  deleteWebhook(webhookId) {
    return this._request('DELETE', `/api/webhooks/${encodeURIComponent(webhookId)}`);
  }

  exportSystemsCsv() {
    return this._request('GET', '/api/exports/systems.csv', { rawText: true });
  }

  exportFriasCsv() {
    return this._request('GET', '/api/exports/frias.csv', { rawText: true });
  }

  exportShadowAiCsv() {
    return this._request('GET', '/api/exports/shadow-ai.csv', { rawText: true });
  }

  exportAuditCsv() {
    return this._request('GET', '/api/exports/audit.csv', { rawText: true });
  }

  exportIso42001Soa() {
    return this._request('GET', '/api/exports/iso42001-soa.json');
  }

  getDossierHtml(systemId) {
    const path = systemId ? `/api/systems/${encodeURIComponent(systemId)}/dossier` : '/api/dossier';
    return this._request('GET', path, { rawText: true });
  }
}

// Offline Ed25519 Certificate Verifiers
function verifyConformityCertificate(certString, jwks) {
  return verifyEd25519Certificate(certString, jwks, 'AIGF1');
}

function verifyFriaCertificate(certString, jwks) {
  return verifyEd25519Certificate(certString, jwks, 'AIFR1');
}

function verifyRedTeamCertificate(certString, jwks) {
  return verifyEd25519Certificate(certString, jwks, 'AIRT1');
}

function verifyShadowAiCertificate(certString, jwks) {
  return verifyEd25519Certificate(certString, jwks, 'AISA1');
}

function verifyPostureCertificate(certString, jwks) {
  return verifyEd25519Certificate(certString, jwks, 'AIGP1');
}

/**
 * Express/Connect middleware enforcing EU AI Act deployment compliance before serving AI inference routes.
 * Responds with HTTP 451 (Unavailable For Legal Reasons) if the registered AI system is BLOCKED.
 */
function requireAiDeployGate(client, resolveSystemId, options = {}) {
  const failClosed = options.failClosed !== false;
  return async function aiDeployGateMiddleware(req, res, next) {
    try {
      const systemId = typeof resolveSystemId === 'function' ? resolveSystemId(req) : resolveSystemId;
      const result = await client.evaluateDeployGate(systemId);
      req.aiGovGate = result;
      if (result.decision !== 'ALLOW') {
        res.statusCode = 451;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(
          JSON.stringify({
            error: 'AI_GOVERNANCE_GATE_BLOCKED',
            status: 451,
            systemId: result.systemId,
            riskTier: result.riskTier,
            reasons: result.reasons
          })
        );
        return;
      }
      return next();
    } catch (err) {
      if (!failClosed) return next();
      res.statusCode = 503;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: 'AI_GOVERNANCE_UNREACHABLE', message: err.message }));
    }
  };
}

/**
 * Express/Connect webhook signature verification middleware for incoming AIGovForge events.
 */
function aiGovForgeWebhookMiddleware(secret, options = {}) {
  const toleranceSec = Number(options.toleranceSec || 300);
  return function verifyAigovWebhook(req, res, next) {
    const rawBody = req.rawBody !== undefined ? req.rawBody : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const check = verifyWebhookSignature(rawBody, req.headers || {}, secret, toleranceSec);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: 'INVALID_WEBHOOK_SIGNATURE', reason: check.reason }));
      return;
    }
    req.aiGovWebhook = check;
    return next();
  };
}

module.exports = {
  AIGovForgeClient,
  AIGovForgeError,
  verifyEd25519Certificate,
  verifyConformityCertificate,
  verifyFriaCertificate,
  verifyRedTeamCertificate,
  verifyShadowAiCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireAiDeployGate,
  aiGovForgeWebhookMiddleware
};
