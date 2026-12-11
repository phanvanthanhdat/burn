'use strict';

const { verifyEd25519Certificate } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');

class VulnForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3838').replace(/\/+$/, '');
    this.apiKey = options.apiKey || '';
    this.timeoutMs = Number(options.timeoutMs) || 8000;
  }

  async _request(method, routePath, options = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    const headers = {
      ...(this.apiKey ? { 'X-API-Key': this.apiKey } : {}),
      ...(options.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {})
    };
    try {
      const res = await fetch(`${this.baseUrl}${routePath}`, {
        method,
        headers,
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
        signal: controller.signal
      });
      // Decode via Buffer.from(arrayBuffer) so UTF-8 BOM (0xEF 0xBB 0xBF) is preserved intact on CSV exports
      const rawBuf = Buffer.from(await res.arrayBuffer());
      const rawText = rawBuf.toString('utf8');
      if (options.raw) {
        if (!res.ok) {
          const err = new Error(`VulnForge HTTP ${res.status}: ${rawText}`);
          err.statusCode = res.status;
          throw err;
        }
        return rawText;
      }
      let data = {};
      try { data = JSON.parse(rawText); } catch { data = { raw: rawText }; }
      if (!res.ok) {
        const err = new Error(data.message || data.error || `VulnForge HTTP ${res.status}`);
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
  calculateCvss(vector) { return this._request('POST', '/api/cvss/calculate', { body: { vector } }); }
  listAssets() { return this._request('GET', '/api/assets'); }
  createAsset(body) { return this._request('POST', '/api/assets', { body }); }
  getAssetSecurityGate(assetId, query = {}) {
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(query)) {
      if (v !== undefined && v !== null) params.set(k, String(v));
    }
    const qs = params.toString() ? `?${params.toString()}` : '';
    return this._request('GET', `/api/assets/${encodeURIComponent(assetId)}/security-gate${qs}`);
  }
  listEngagements() { return this._request('GET', '/api/engagements'); }
  createEngagement(body) { return this._request('POST', '/api/engagements', { body }); }
  issuePortalLink(engagementId, body) {
    return this._request('POST', `/api/engagements/${encodeURIComponent(engagementId)}/portal-link`, { body });
  }
  revokePortalLink(jti) { return this._request('POST', '/api/portal/revoke', { body: { jti } }); }
  listFindings(filters = {}) {
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(filters)) {
      if (v !== undefined && v !== null && v !== '') params.set(k, String(v));
    }
    const qs = params.toString() ? `?${params.toString()}` : '';
    return this._request('GET', `/api/findings${qs}`);
  }
  createFinding(body) { return this._request('POST', '/api/findings', { body }); }
  getFinding(findingId) { return this._request('GET', `/api/findings/${encodeURIComponent(findingId)}`); }
  triageFinding(findingId, body) { return this._request('PATCH', `/api/findings/${encodeURIComponent(findingId)}/triage`, { body }); }
  submitFix(findingId, body) { return this._request('POST', `/api/findings/${encodeURIComponent(findingId)}/submit-fix`, { body }); }
  verifyRetest(findingId, body) { return this._request('POST', `/api/findings/${encodeURIComponent(findingId)}/retest`, { body }); }
  ingestSarif(assetId, sarif, engagementId = null) {
    return this._request('POST', '/api/ingest/sarif', { body: { assetId, engagementId, sarif } });
  }
  listWaivers() { return this._request('GET', '/api/waivers'); }
  requestRiskAcceptance(body) { return this._request('POST', '/api/waivers', { body }); }
  decideRiskAcceptance(waiverId, body) { return this._request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/decision`, { body }); }
  storeVaultItem(body) { return this._request('POST', '/api/vault', { body }); }
  decryptVaultItem(vaultItemId) { return this._request('GET', `/api/vault/${encodeURIComponent(vaultItemId)}/decrypt`); }
  rotateVaultKey() { return this._request('POST', '/api/vault/rotate-key', { body: {} }); }
  rotateSigningKey() { return this._request('POST', '/api/keys/rotate-signing', { body: {} }); }
  runGovernanceSweep(body = {}) { return this._request('POST', '/api/governance/sweep', { body }); }
  issuePostureCertificate() { return this._request('POST', '/api/certificates/posture', { body: {} }); }
  verifyAuditChain() { return this._request('GET', '/api/audit/verify'); }
  exportCsv(kind = 'findings') { return this._request('GET', `/api/exports/${encodeURIComponent(kind)}.csv`, { raw: true }); }
  exportEvidencePackHtml() { return this._request('GET', '/api/exports/evidence-pack.html', { raw: true }); }
  exportForensicBundle() { return this._request('GET', '/api/exports/forensic-bundle.json'); }
}

function verifyRetestCertificateOffline(certString, jwks) {
  return verifyEd25519Certificate(certString, jwks, 'VFRR1');
}

function verifyRiskAcceptanceCertificateOffline(certString, jwks) {
  return verifyEd25519Certificate(certString, jwks, 'VFRA1');
}

function verifyPostureCertificateOffline(certString, jwks) {
  return verifyEd25519Certificate(certString, jwks, 'VFPS1');
}

function requireAssetSecurityGate(client, options = {}) {
  const query = {
    maxCritical: options.maxCritical,
    maxHigh: options.maxHigh,
    minScore: options.minScore,
    blockOnKev: options.blockOnKev,
    blockOnSlaBreach: options.blockOnSlaBreach
  };
  return async function vulnForgeSecurityGate(req, res, next) {
    try {
      const assetId = options.assetId || (req.headers && req.headers['x-vulnforge-asset-id']);
      if (!assetId) {
        res.status(400).json({ error: 'ASSET_ID_REQUIRED', message: 'Missing assetId for VulnForge security gate' });
        return;
      }
      const { gate } = await client.getAssetSecurityGate(assetId, query);
      if (!gate.passed) {
        res.status(503).json({
          error: 'VULN_SECURITY_GATE_BLOCKED',
          assetId,
          score: gate.score,
          blockers: gate.blockers,
          blockingFindings: gate.blockingFindings
        });
        return;
      }
      req.vulnForgeGate = gate;
      next();
    } catch (err) {
      res.status(503).json({ error: 'VULN_GATE_ERROR', message: err.message });
    }
  };
}

function vulnForgeWebhookMiddleware(options = {}) {
  const secret = options.secret || '';
  const toleranceSec = Number(options.toleranceSec) || 300;
  return function verifyVulnForgeWebhook(req, res, next) {
    const rawBody = req.rawBody !== undefined
      ? req.rawBody
      : (typeof req.body === 'string' || Buffer.isBuffer(req.body) ? req.body : JSON.stringify(req.body || {}));
    const check = verifyWebhookSignature(rawBody, req.headers || {}, secret, toleranceSec);
    if (!check.valid) {
      res.status(401).json({ error: 'INVALID_WEBHOOK_SIGNATURE', reason: check.reason });
      return;
    }
    req.vulnForgeWebhook = check;
    next();
  };
}

module.exports = {
  VulnForgeClient,
  verifyRetestCertificateOffline,
  verifyRiskAcceptanceCertificateOffline,
  verifyPostureCertificateOffline,
  verifyWebhookSignature,
  requireAssetSecurityGate,
  vulnForgeWebhookMiddleware
};
