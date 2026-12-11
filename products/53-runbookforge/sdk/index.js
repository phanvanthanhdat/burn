'use strict';

const {
  verifyCertificateWithJwks,
  verifyWebhookSignature,
} = require('../src/security');

class RunbookForgeClient {
  constructor(opts = {}) {
    this.baseUrl = String(opts.baseUrl || 'http://127.0.0.1:4053').replace(/\/+$/, '');
    this.apiKey = opts.apiKey || '';
    this.actor = opts.actor || null;
    this.timeoutMs = Math.max(1000, Number(opts.timeoutMs) || 10000);
  }

  async _request(method, routePath, { body = null, headers = {}, allowStatusCodes = [] } = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    const reqHeaders = { ...headers };
    if (this.apiKey && !reqHeaders.Authorization) {
      reqHeaders.Authorization = `Bearer ${this.apiKey}`;
    }
    if (this.actor && !reqHeaders['X-Actor-Email']) {
      reqHeaders['X-Actor-Email'] = this.actor;
    }
    if (body !== null) {
      reqHeaders['Content-Type'] = 'application/json';
    }
    try {
      const res = await fetch(`${this.baseUrl}${routePath}`, {
        method,
        headers: reqHeaders,
        body: body !== null ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });
      const text = await res.text();
      let parsed = text;
      try {
        parsed = text ? JSON.parse(text) : {};
      } catch {
        // leave raw string for non-JSON responses
      }
      if (!res.ok && !allowStatusCodes.includes(res.status)) {
        const err = new Error((parsed && parsed.error) || `HTTP ${res.status} on ${method} ${routePath}`);
        err.statusCode = res.status;
        err.code = (parsed && parsed.code) || 'HTTP_ERROR';
        err.body = parsed;
        throw err;
      }
      return { status: res.status, ok: res.ok, data: parsed };
    } finally {
      clearTimeout(timer);
    }
  }

  async health() {
    return (await this._request('GET', '/api/health')).data;
  }

  async getJwks() {
    return (await this._request('GET', '/.well-known/jwks.json')).data;
  }

  async getOverview() {
    return (await this._request('GET', '/api/overview')).data;
  }

  async getRadar() {
    return (await this._request('GET', '/api/radar')).data;
  }

  async runSweep(opts = {}) {
    return (await this._request('POST', '/api/radar/sweep', { body: opts })).data;
  }

  async issuePostureCertificate() {
    return (await this._request('POST', '/api/posture/certificate', { body: {} })).data;
  }

  async setGlobalFreeze(active, reason = '') {
    return (await this._request('POST', '/api/workspace/freeze', { body: { active, reason } })).data;
  }

  async listServices() {
    return (await this._request('GET', '/api/services')).data;
  }

  async registerService(service) {
    return (await this._request('POST', '/api/services', { body: service })).data;
  }

  async listRunbooks(query = {}) {
    const qs = new URLSearchParams(query).toString();
    return (await this._request('GET', `/api/runbooks${qs ? `?${qs}` : ''}`)).data;
  }

  async lintRunbook(definition) {
    return (await this._request('POST', '/api/runbooks/lint', { body: definition })).data;
  }

  async createRunbook(runbook) {
    return (await this._request('POST', '/api/runbooks', { body: runbook })).data;
  }

  async updateRunbook(runbookId, revision) {
    return (await this._request('PUT', `/api/runbooks/${encodeURIComponent(runbookId)}`, { body: revision })).data;
  }

  async publishRunbook(runbookId) {
    return (await this._request('POST', `/api/runbooks/${encodeURIComponent(runbookId)}/publish`, { body: {} })).data;
  }

  async verifyRunbookFreshness(runbookId, opts = {}) {
    return (await this._request('POST', `/api/runbooks/${encodeURIComponent(runbookId)}/verify`, { body: opts })).data;
  }

  async diffRunbook(runbookId, fromVersion, toVersion) {
    return (
      await this._request(
        'GET',
        `/api/runbooks/${encodeURIComponent(runbookId)}/diff?from=${encodeURIComponent(fromVersion)}&to=${encodeURIComponent(toVersion)}`
      )
    ).data;
  }

  async startExecution(input) {
    return (await this._request('POST', '/api/executions', { body: input })).data;
  }

  async getExecution(executionId) {
    return (await this._request('GET', `/api/executions/${encodeURIComponent(executionId)}`)).data;
  }

  async requestStepApproval(executionId, stepId, input = {}) {
    return (
      await this._request(
        'POST',
        `/api/executions/${encodeURIComponent(executionId)}/steps/${encodeURIComponent(stepId)}/request-approval`,
        { body: input }
      )
    ).data;
  }

  async decideApproval(approvalId, decision, notes = '', actorEmail = null) {
    const headers = actorEmail ? { 'X-Actor-Email': actorEmail } : {};
    return (
      await this._request('POST', `/api/approvals/${encodeURIComponent(approvalId)}/decide`, {
        body: { decision, notes },
        headers,
      })
    ).data;
  }

  async executeStep(executionId, stepId, input = {}) {
    return (
      await this._request(
        'POST',
        `/api/executions/${encodeURIComponent(executionId)}/steps/${encodeURIComponent(stepId)}/execute`,
        { body: input }
      )
    ).data;
  }

  async completeExecution(executionId, input = {}) {
    return (await this._request('POST', `/api/executions/${encodeURIComponent(executionId)}/complete`, { body: input })).data;
  }

  async abortExecution(executionId, reason) {
    return (await this._request('POST', `/api/executions/${encodeURIComponent(executionId)}/abort`, { body: { reason } })).data;
  }

  async evaluateReadinessGate(input = {}) {
    const res = await this._request('POST', '/api/gate/evaluate', {
      body: input,
      allowStatusCodes: [409],
    });
    return res.data;
  }

  async rotateSigningKey() {
    return (await this._request('POST', '/api/signing-keys/rotate', { body: {} })).data;
  }

  async storeVaultDocument(doc) {
    return (await this._request('POST', '/api/vault/documents', { body: doc })).data;
  }

  async decryptVaultDocument(docId, version = null) {
    const qs = version ? `?version=${encodeURIComponent(version)}` : '';
    return (await this._request('GET', `/api/vault/documents/${encodeURIComponent(docId)}/decrypt${qs}`)).data;
  }

  async rotateVaultKek() {
    return (await this._request('POST', '/api/vault/rotate-kek', { body: {} })).data;
  }

  async createPortal(portal) {
    return (await this._request('POST', '/api/portals', { body: portal })).data;
  }

  async revokePortalToken(jti, reason = 'sdk_revoke') {
    return (await this._request('POST', '/api/portals/revoke-token', { body: { jti, reason } })).data;
  }

  async registerWebhook(webhook) {
    return (await this._request('POST', '/api/webhooks', { body: webhook })).data;
  }

  async rotateWebhookSecret(webhookId, graceHours = 24) {
    return (await this._request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/rotate-secret`, { body: { graceHours } })).data;
  }

  async testWebhook(webhookId) {
    return (await this._request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/test`, { body: {} })).data;
  }

  async createApiKey(input) {
    return (await this._request('POST', '/api/keys', { body: input })).data;
  }

  async verifyAuditChain() {
    return (await this._request('GET', '/api/audit/verify')).data;
  }
}

function verifyCertificateOffline(cert, jwks, expectedType = null) {
  if (expectedType && (!cert || cert.type !== expectedType)) {
    return { valid: false, reason: `EXPECTED_TYPE_${expectedType}` };
  }
  return verifyCertificateWithJwks(cert, jwks);
}

function verifyExecutionCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, jwks, 'RFEX1');
}

function verifyApprovalCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, jwks, 'RFAP1');
}

function verifyDrillCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, jwks, 'RFDR1');
}

function verifyPostureCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, jwks, 'RFPS1');
}

function requireRunbookReadinessGate(opts = {}) {
  const client = opts.client || new RunbookForgeClient(opts);
  const serviceSlug = opts.serviceSlug || opts.serviceId;
  const environment = opts.environment || 'prod';
  const failClosed = opts.failClosed !== false;

  return async function runbookReadinessMiddleware(req, res, next) {
    try {
      const gate = await client.evaluateReadinessGate({
        serviceSlug,
        environment,
        requireFresh: opts.requireFresh !== false,
        blockOnActiveIncident: opts.blockOnActiveIncident !== false,
      });
      req.runbookGate = gate;
      if (!gate.allowed) {
        return res.status(423).json({
          error: 'Operation blocked by RunbookForge Readiness Gate',
          code: 'RUNBOOK_READINESS_GATE_BLOCKED',
          serviceSlug,
          environment,
          blockers: gate.blockers,
        });
      }
      return next();
    } catch (err) {
      if (failClosed) {
        return res.status(503).json({
          error: `RunbookForge readiness check unavailable: ${err.message}`,
          code: 'READINESS_GATE_UNAVAILABLE',
        });
      }
      return next();
    }
  };
}

function runbookForgeWebhookMiddleware(opts = {}) {
  const secrets = [opts.secret, opts.previousSecret].filter(Boolean);
  const toleranceSec = Number(opts.toleranceSec) || 300;

  return function verifyRunbookForgeWebhook(req, res, next) {
    const rawBody =
      typeof req.rawBody === 'string'
        ? req.rawBody
        : Buffer.isBuffer(req.body)
          ? req.body.toString('utf8')
          : typeof req.body === 'string'
            ? req.body
            : JSON.stringify(req.body || {});
    const header = req.headers['x-runbookforge-signature'];
    const result = verifyWebhookSignature(rawBody, header, secrets, toleranceSec);
    if (!result.valid) {
      return res.status(401).json({
        error: `Invalid RunbookForge webhook signature: ${result.reason}`,
        code: 'INVALID_WEBHOOK_SIGNATURE',
      });
    }
    req.runbookForgeWebhook = {
      verified: true,
      timestamp: result.timestamp,
      event: req.headers['x-runbookforge-event'] || null,
      deliveryId: req.headers['x-runbookforge-delivery'] || null,
    };
    return next();
  };
}

module.exports = {
  RunbookForgeClient,
  verifyCertificateOffline,
  verifyExecutionCertificate,
  verifyApprovalCertificate,
  verifyDrillCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireRunbookReadinessGate,
  runbookForgeWebhookMiddleware,
};
