'use strict';

const {
  verifyCertificateWithJwks,
  verifyWebhookSignature,
} = require('../src/security');

class DataForgeClient {
  constructor(options = {}) {
    if (!options.baseUrl) {
      throw new Error('DataForgeClient requires baseUrl');
    }
    this.baseUrl = String(options.baseUrl).replace(/\/+$/, '');
    this.apiKey = options.apiKey || '';
    this.timeoutMs = options.timeoutMs || 10000;
  }

  async _request(method, endpoint, { body = null, headers = {}, rawText = false, allowStatuses = [] } = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    const reqHeaders = {
      ...(this.apiKey ? { 'x-api-key': this.apiKey } : {}),
      ...(body !== null ? { 'content-type': 'application/json' } : {}),
      ...headers,
    };

    try {
      const res = await fetch(`${this.baseUrl}${endpoint}`, {
        method,
        headers: reqHeaders,
        body: body !== null ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });
      const buf = Buffer.from(await res.arrayBuffer());
      const text = buf.toString('utf8');

      if (!res.ok && !allowStatuses.includes(res.status)) {
        let parsed = null;
        try {
          parsed = JSON.parse(text);
        } catch {
          // non-JSON error
        }
        const err = new Error(parsed?.message || `HTTP ${res.status} ${method} ${endpoint}`);
        err.statusCode = res.status;
        err.code = parsed?.error || 'HTTP_ERROR';
        err.payload = parsed;
        throw err;
      }

      if (rawText) {
        return { status: res.status, text, buffer: buf, headers: res.headers };
      }
      const data = text ? JSON.parse(text) : {};
      return { status: res.status, data, headers: res.headers };
    } finally {
      clearTimeout(timer);
    }
  }

  async health() {
    return (await this._request('GET', '/health')).data;
  }

  async getJwks() {
    return (await this._request('GET', '/.well-known/jwks.json')).data;
  }

  async getSummary() {
    return (await this._request('GET', '/api/summary')).data;
  }

  async listContracts(filters = {}) {
    const q = new URLSearchParams();
    if (filters.domain) q.set('domain', filters.domain);
    if (filters.tier) q.set('tier', filters.tier);
    const qs = q.toString() ? `?${q.toString()}` : '';
    return (await this._request('GET', `/api/contracts${qs}`)).data;
  }

  async getContract(datasetKey) {
    return (await this._request('GET', `/api/contracts/${encodeURIComponent(datasetKey)}`)).data;
  }

  async lintContract(spec) {
    return (await this._request('POST', '/api/contracts/lint', { body: spec })).data;
  }

  async createContract(spec) {
    return (await this._request('POST', '/api/contracts', { body: spec })).data;
  }

  async updateContract(datasetKey, patch) {
    return (await this._request('PATCH', `/api/contracts/${encodeURIComponent(datasetKey)}`, { body: patch })).data;
  }

  async diffSchema(datasetKey, observedSchema) {
    return (
      await this._request('POST', `/api/contracts/${encodeURIComponent(datasetKey)}/diff-schema`, {
        body: { observedSchema },
      })
    ).data;
  }

  async exportOdcsYaml(datasetKey) {
    return (await this._request('GET', `/api/contracts/${encodeURIComponent(datasetKey)}/odcs`, { rawText: true })).text;
  }

  async addLineageEdge(edge) {
    return (await this._request('POST', '/api/lineage', { body: edge })).data;
  }

  async getBlastRadius(datasetKey, column = null) {
    const qs = column ? `?column=${encodeURIComponent(column)}` : '';
    return (await this._request('GET', `/api/lineage/${encodeURIComponent(datasetKey)}/blast-radius${qs}`)).data;
  }

  async ingestQualityRun(payload) {
    return (await this._request('POST', '/api/quality/runs', { body: payload })).data;
  }

  async evaluateDataGate(payload) {
    const res = await this._request('POST', '/api/gate/evaluate', {
      body: payload,
      allowStatuses: [409, 423],
    });
    return {
      ...res.data,
      datasetStatus: res.data.status || null,
      status: res.status,
    };
  }

  async listIncidents(status = null) {
    const qs = status ? `?status=${encodeURIComponent(status)}` : '';
    return (await this._request('GET', `/api/incidents${qs}`)).data;
  }

  async resolveIncident(incidentId, note = 'Resolved') {
    return (await this._request('POST', `/api/incidents/${encodeURIComponent(incidentId)}/resolve`, { body: { note } })).data;
  }

  async requestWaiver(payload) {
    return (await this._request('POST', '/api/waivers', { body: payload })).data;
  }

  async approveWaiver(waiverId, note = '') {
    return (await this._request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/approve`, { body: { note } })).data;
  }

  async revokeWaiver(waiverId, reason = 'Revoked') {
    return (await this._request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/revoke`, { body: { reason } })).data;
  }

  async runRadarSweep(opts = {}) {
    return (await this._request('POST', '/api/radar/sweep', { body: opts })).data;
  }

  async certifyMonthlySla(opts = {}) {
    return (await this._request('POST', '/api/certificates/sla', { body: opts })).data;
  }

  async certifyPosture() {
    return (await this._request('POST', '/api/certificates/posture', { body: {} })).data;
  }

  async storeVaultArtifact(payload) {
    return (await this._request('POST', '/api/vault/artifacts', { body: payload })).data;
  }

  async decryptVaultArtifact(artifactId) {
    return (await this._request('POST', `/api/vault/artifacts/${encodeURIComponent(artifactId)}/decrypt`, { body: {} })).data;
  }

  async rotateVaultKek() {
    return (await this._request('POST', '/api/vault/rotate-kek', { body: {} })).data;
  }

  async registerWebhook(payload) {
    return (await this._request('POST', '/api/webhooks', { body: payload })).data;
  }

  async rotateWebhookSecret(webhookId) {
    return (await this._request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/rotate-secret`, { body: {} })).data;
  }

  async replayDelivery(deliveryId) {
    return (await this._request('POST', `/api/webhooks/deliveries/${encodeURIComponent(deliveryId)}/replay`, { body: {} })).data;
  }

  async createApiKey(payload) {
    return (await this._request('POST', '/api/api-keys', { body: payload })).data;
  }

  async exportCsv(kind = 'contracts') {
    return (await this._request('GET', `/api/exports/csv?kind=${encodeURIComponent(kind)}`, { rawText: true })).text;
  }
}

function verifyCertificateOffline(cert, jwks) {
  return verifyCertificateWithJwks(cert, jwks);
}

function requireHealthyDataset({ client, datasetKey, strictWarn = false, includeUpstream = true }) {
  if (!client) throw new Error('requireHealthyDataset requires a DataForgeClient instance');
  return async function dataForgeGateMiddleware(req, res, next) {
    try {
      const targetKey = typeof datasetKey === 'function' ? datasetKey(req) : datasetKey;
      const gate = await client.evaluateDataGate({
        datasetKey: targetKey,
        strictWarn,
        includeUpstream,
      });
      res.setHeader('x-dataforge-dataset', String(targetKey));
      res.setHeader('x-dataforge-decision', gate.decision || 'BLOCK');
      if (gate.healthScore !== undefined) {
        res.setHeader('x-dataforge-health-score', String(gate.healthScore));
      }
      if (gate.decision !== 'ALLOW') {
        const status = gate.httpStatus === 423 ? 423 : 503;
        res.status(status).json({
          error: gate.code || 'DATA_GATE_BLOCKED',
          datasetKey: targetKey,
          reasons: gate.reasons || [],
          blastRadius: gate.blastRadius || null,
        });
        return;
      }
      req.dataForgeGate = gate;
      next();
    } catch (err) {
      next(err);
    }
  };
}

function dataForgeWebhookMiddleware({ secret, previousSecret = null, toleranceSec = 300 }) {
  return function verifyDataForgeWebhook(req, res, next) {
    const rawBody =
      typeof req.rawBody === 'string'
        ? req.rawBody
        : Buffer.isBuffer(req.rawBody)
          ? req.rawBody.toString('utf8')
          : typeof req.body === 'string'
            ? req.body
            : JSON.stringify(req.body || {});
    const sigHeader = req.headers['x-dataforge-signature'];
    const result = verifyWebhookSignature(rawBody, sigHeader, secret, {
      previousSecret,
      toleranceSec,
    });
    if (!result.valid) {
      res.status(401).json({ error: 'INVALID_WEBHOOK_SIGNATURE', reason: result.reason });
      return;
    }
    req.dataForgeWebhook = result;
    next();
  };
}

module.exports = {
  DataForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  requireHealthyDataset,
  dataForgeWebhookMiddleware,
};
