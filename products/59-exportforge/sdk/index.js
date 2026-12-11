'use strict';

const http = require('http');
const https = require('https');
const {
  verifyCertificateWithJwks,
  verifyWebhookSignature,
} = require('../src/security');

class ExportForgeClient {
  constructor({ baseUrl, apiKey, actorId = null, timeoutMs = 10000 } = {}) {
    if (!baseUrl) throw new Error('ExportForgeClient requires baseUrl');
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey || '';
    this.actorId = actorId || null;
    this.timeoutMs = timeoutMs;
  }

  _request(method, routePath, { body = null, headers = {}, rawBuffer = false } = {}) {
    return new Promise((resolve, reject) => {
      const target = new URL(`${this.baseUrl}${routePath}`);
      const lib = target.protocol === 'https:' ? https : http;
      const bodyStr = body !== null && body !== undefined ? JSON.stringify(body) : null;
      const reqHeaders = {
        ...headers,
      };
      if (this.apiKey && !reqHeaders.Authorization) {
        reqHeaders.Authorization = `Bearer ${this.apiKey}`;
      }
      if (this.actorId && !reqHeaders['X-Actor-Id']) {
        reqHeaders['X-Actor-Id'] = this.actorId;
      }
      if (bodyStr !== null) {
        reqHeaders['Content-Type'] = 'application/json';
        reqHeaders['Content-Length'] = Buffer.byteLength(bodyStr, 'utf8');
      }

      const req = lib.request(
        {
          hostname: target.hostname,
          port: target.port || (target.protocol === 'https:' ? 443 : 80),
          path: `${target.pathname}${target.search}`,
          method,
          headers: reqHeaders,
          timeout: this.timeoutMs,
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            const buf = Buffer.concat(chunks);
            if (rawBuffer) {
              return resolve({ status: res.statusCode, headers: res.headers, buffer: buf });
            }
            const text = buf.toString('utf8');
            let json = null;
            try {
              json = text ? JSON.parse(text) : {};
            } catch (_) {
              json = { raw: text };
            }
            resolve({ status: res.statusCode, headers: res.headers, data: json, raw: text, buffer: buf });
          });
        }
      );
      req.on('timeout', () => {
        req.destroy(new Error('Request timeout'));
      });
      req.on('error', reject);
      if (bodyStr !== null) req.write(bodyStr);
      req.end();
    });
  }

  health() { return this._request('GET', '/health'); }
  publicSummary() { return this._request('GET', '/api/public/summary'); }
  getJwks() { return this._request('GET', '/.well-known/jwks.json'); }
  getSummary() { return this._request('GET', '/api/summary'); }

  lintBlueprint(spec) { return this._request('POST', '/api/blueprints/lint', { body: spec }); }
  listBlueprints() { return this._request('GET', '/api/blueprints'); }
  createBlueprint(spec) { return this._request('POST', '/api/blueprints', { body: spec }); }
  updateBlueprint(id, patch) { return this._request('PATCH', `/api/blueprints/${encodeURIComponent(id)}`, { body: patch }); }

  ingestRows(datasetKey, rows, mode = 'append') {
    return this._request('POST', `/api/datasets/${encodeURIComponent(datasetKey)}/rows`, { body: { rows, mode } });
  }

  runExport(payload) { return this._request('POST', '/api/exports/run', { body: payload }); }
  listRuns(tenantId = null) {
    const q = tenantId ? `?tenantId=${encodeURIComponent(tenantId)}` : '';
    return this._request('GET', `/api/exports/runs${q}`);
  }
  issueDownloadLink(runId, payload = {}) {
    return this._request('POST', `/api/exports/runs/${encodeURIComponent(runId)}/links`, { body: payload });
  }
  downloadByToken(token) {
    return this._request('GET', `/api/downloads/${encodeURIComponent(token)}`, { rawBuffer: true });
  }
  revokeDownloadLink(linkId, reason = 'Revoked via SDK') {
    return this._request('POST', `/api/downloads/${encodeURIComponent(linkId)}/revoke`, { body: { reason } });
  }

  createSchedule(payload) { return this._request('POST', '/api/schedules', { body: payload }); }
  listSchedules() { return this._request('GET', '/api/schedules'); }
  tickSchedules(payload = {}) { return this._request('POST', '/api/schedules/tick', { body: payload }); }

  requestWaiver(payload) { return this._request('POST', '/api/waivers', { body: payload }); }
  decideWaiver(waiverId, decision, notes = '') {
    return this._request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/decide`, { body: { decision, notes } });
  }

  evaluateGate(payload, { strict = false } = {}) {
    const q = strict ? '?strict=1' : '';
    return this._request('POST', `/api/gate/evaluate${q}`, { body: payload });
  }
  setWorkspaceFreeze(frozen, reason = '') {
    return this._request('POST', '/api/freeze/workspace', { body: { frozen, reason } });
  }
  setTenantFreeze(tenantId, frozen, reason = '') {
    return this._request('POST', `/api/freeze/tenants/${encodeURIComponent(tenantId)}`, { body: { frozen, reason } });
  }

  runRadarSweep(nowIso = null) { return this._request('POST', '/api/radar/sweep', { body: nowIso ? { nowIso } : {} }); }
  rotateSigningKey() { return this._request('POST', '/api/signing-keys/rotate', { body: {} }); }
  verifyCertificate(certificate) { return this._request('POST', '/api/certs/verify', { body: { certificate } }); }

  storeVaultArtifact(payload) { return this._request('POST', '/api/vault', { body: payload }); }
  decryptVaultArtifact(id, reason) {
    return this._request('POST', `/api/vault/${encodeURIComponent(id)}/decrypt`, { body: { reason } });
  }
  shredVaultArtifact(id, reason = 'GDPR erasure') {
    return this._request('POST', `/api/vault/${encodeURIComponent(id)}/shred`, { body: { reason } });
  }
  rotateVaultKey() { return this._request('POST', '/api/vault/rotate-key', { body: {} }); }

  createPortal(payload) { return this._request('POST', '/api/portals', { body: payload }); }
  revokePortalToken(jti) { return this._request('POST', '/api/portals/tokens/revoke', { body: { jti } }); }

  registerWebhook(payload) { return this._request('POST', '/api/webhooks', { body: payload }); }
  rotateWebhookSecret(id) { return this._request('POST', `/api/webhooks/${encodeURIComponent(id)}/rotate-secret`, { body: {} }); }
  testWebhook(id) { return this._request('POST', `/api/webhooks/${encodeURIComponent(id)}/test`, { body: {} }); }
  replayDelivery(deliveryId) { return this._request('POST', `/api/webhooks/deliveries/${encodeURIComponent(deliveryId)}/replay`, { body: {} }); }

  createApiKey(payload) { return this._request('POST', '/api/keys', { body: payload }); }
  revokeApiKey(id) { return this._request('POST', `/api/keys/${encodeURIComponent(id)}/revoke`, { body: {} }); }

  exportRunsCsvRaw() { return this._request('GET', '/api/exports/runs.csv', { rawBuffer: true }); }
  exportGovernanceHtml() { return this._request('GET', '/api/exports/governance-pack.html'); }
  verifyAuditChain() { return this._request('GET', '/api/audit/verify'); }
}

function verifyCertificateOffline(certificate, jwks) {
  return verifyCertificateWithJwks(certificate, jwks);
}

function requireExportComplianceGate({
  client,
  blueprintId = null,
  tenantId = null,
  unmaskedPii = false,
  strictWarn = false,
  resolveContext = null,
} = {}) {
  if (!client) throw new Error('requireExportComplianceGate requires an ExportForgeClient instance');
  return async function exportComplianceGateMiddleware(req, res, next) {
    try {
      const ctx = typeof resolveContext === 'function' ? resolveContext(req) : {};
      const bpId = ctx.blueprintId || blueprintId || (req.body && req.body.blueprintId) || (req.params && req.params.blueprintId);
      const tId = ctx.tenantId || tenantId || (req.body && req.body.tenantId) || (req.headers && req.headers['x-tenant-id']);
      const rawPii = ctx.unmaskedPii !== undefined ? Boolean(ctx.unmaskedPii) : Boolean(unmaskedPii || (req.body && req.body.unmaskedPii));

      const result = await client.evaluateGate({
        blueprintId: bpId,
        tenantId: tId,
        unmaskedPii: rawPii,
        strictWarn,
      });

      if (!result.data || !result.data.allowed) {
        const blockers = (result.data && result.data.blockers) || [];
        const isFrozen = blockers.some((b) => b.code === 'WORKSPACE_FROZEN' || b.code === 'TENANT_FROZEN');
        const status = isFrozen ? 423 : 409;
        if (typeof res.status === 'function') {
          return res.status(status).json({
            error: 'Export blocked by ExportForge compliance gate',
            code: isFrozen ? 'EXPORT_FROZEN' : 'EXPORT_GATE_BLOCKED',
            gate: result.data,
          });
        }
        res.statusCode = status;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: 'Export blocked by ExportForge compliance gate', gate: result.data }));
        return;
      }

      req.exportGate = result.data;
      return next();
    } catch (err) {
      return next(err);
    }
  };
}

function exportForgeWebhookMiddleware({ secret, previousSecret = null, toleranceSeconds = 300 } = {}) {
  return function verifyExportForgeWebhook(req, res, next) {
    const rawBody = req.rawBody !== undefined
      ? req.rawBody
      : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const sig = req.headers && (req.headers['x-exportforge-signature'] || req.headers['X-ExportForge-Signature']);
    const check = verifyWebhookSignature(rawBody, sig, secret, { previousSecret, toleranceSeconds });
    if (!check.valid) {
      if (typeof res.status === 'function') {
        return res.status(401).json({ error: 'Invalid ExportForge webhook signature', code: check.error });
      }
      res.statusCode = 401;
      res.end(JSON.stringify({ error: 'Invalid ExportForge webhook signature', code: check.error }));
      return;
    }
    req.exportForgeWebhookVerified = true;
    return next();
  };
}

module.exports = {
  ExportForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  requireExportComplianceGate,
  exportForgeWebhookMiddleware,
};
