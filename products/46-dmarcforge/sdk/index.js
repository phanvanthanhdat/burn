'use strict';

const { verifyEd25519Certificate } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');

class DMARCForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:4046', apiKey = '', actorEmail = 'sdk@dmarcforge.local', timeoutMs = 10000 } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/$/, '');
    this.apiKey = apiKey;
    this.actorEmail = actorEmail;
    this.timeoutMs = timeoutMs;
  }

  async _request(method, endpoint, { body = null, rawText = false, actorEmail = null } = {}) {
    const headers = {};
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    if (actorEmail || this.actorEmail) headers['X-Actor-Email'] = actorEmail || this.actorEmail;
    if (body !== null && body !== undefined) headers['Content-Type'] = 'application/json';

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await fetch(`${this.baseUrl}${endpoint}`, {
        method,
        headers,
        body: body !== null && body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal
      });
      // Preserve raw UTF-8 BOM bytes (0xEF 0xBB 0xBF) on CSV/text downloads
      const rawBuf = Buffer.from(await res.arrayBuffer());
      const text = rawBuf.toString('utf8');
      const contentType = res.headers.get('content-type') || '';
      const parsed = !rawText && contentType.includes('application/json') && text ? JSON.parse(text) : text;
      if (!res.ok) {
        const err = new Error((parsed && parsed.error) || `HTTP ${res.status}`);
        err.status = res.status;
        err.code = (parsed && parsed.code) || 'HTTP_ERROR';
        err.details = parsed && parsed.details ? parsed.details : null;
        throw err;
      }
      return parsed;
    } finally {
      clearTimeout(timer);
    }
  }

  health() { return this._request('GET', '/api/v1/health'); }
  getJwks() { return this._request('GET', '/.well-known/jwks.json'); }
  getSummary(asOfDate = null) {
    const q = asOfDate ? `?asOfDate=${encodeURIComponent(asOfDate)}` : '';
    return this._request('GET', `/api/v1/summary${q}`);
  }
  listDomains() { return this._request('GET', '/api/v1/domains'); }
  createDomain(input) { return this._request('POST', '/api/v1/domains', { body: input }); }
  getDomain(domainOrId) { return this._request('GET', `/api/v1/domains/${encodeURIComponent(domainOrId)}`); }
  updateDomain(domainOrId, patch) { return this._request('PATCH', `/api/v1/domains/${encodeURIComponent(domainOrId)}`, { body: patch }); }
  getDomainTelemetry(domainOrId) { return this._request('GET', `/api/v1/domains/${encodeURIComponent(domainOrId)}/telemetry`); }
  exportDnsZone(domainOrId) { return this._request('GET', `/api/v1/domains/${encodeURIComponent(domainOrId)}/dns-zone`, { rawText: true }); }

  ingestRua(input) { return this._request('POST', '/api/v1/rua/ingest', { body: input }); }
  listRuaReports(domain = null) {
    const q = domain ? `?domain=${encodeURIComponent(domain)}` : '';
    return this._request('GET', `/api/v1/rua/reports${q}`);
  }
  ingestRuf(input) { return this._request('POST', '/api/v1/ruf/ingest', { body: input }); }

  analyzeSpf(domainOrId, input = {}) {
    return this._request('POST', `/api/v1/domains/${encodeURIComponent(domainOrId)}/spf/analyze`, { body: input });
  }
  flattenSpf(domainOrId, input = {}) {
    return this._request('POST', `/api/v1/domains/${encodeURIComponent(domainOrId)}/spf/flatten`, { body: input });
  }
  putDnsDirectory(input) { return this._request('PUT', '/api/v1/dns-directory', { body: input }); }

  promoteDmarc(domainOrId, input) {
    return this._request('POST', `/api/v1/domains/${encodeURIComponent(domainOrId)}/dmarc/promote`, { body: input });
  }
  checkDeliverabilityGate(domainOrId, { minScore = 75, requireEnforcement = false } = {}) {
    const qs = `?minScore=${encodeURIComponent(minScore)}&requireEnforcement=${requireEnforcement ? 'true' : 'false'}`;
    return this._request('GET', `/api/v1/gate/${encodeURIComponent(domainOrId)}${qs}`);
  }

  listDkimKeys() { return this._request('GET', '/api/v1/dkim/keys'); }
  requestDkimRotation(input, actorEmail = null) {
    return this._request('POST', '/api/v1/dkim/rotations', { body: input, actorEmail });
  }
  approveDkimRotation(rotationId, input = {}, actorEmail = null) {
    return this._request('POST', `/api/v1/dkim/rotations/${encodeURIComponent(rotationId)}/approve`, { body: input, actorEmail });
  }

  runSweep(input = {}) { return this._request('POST', '/api/v1/sweep', { body: input }); }
  issuePostureCertificate() { return this._request('POST', '/api/v1/posture/certificate', { body: {} }); }
  listCertificates() { return this._request('GET', '/api/v1/certificates'); }
  rotateSigningKey() { return this._request('POST', '/api/v1/signing-keys/rotate', { body: {} }); }

  storeVaultDocument(input) { return this._request('POST', '/api/v1/vault/documents', { body: input }); }
  revealVaultDocument(docId, reason) {
    return this._request('POST', `/api/v1/vault/documents/${encodeURIComponent(docId)}/reveal`, { body: { reason } });
  }
  rotateVaultKey() { return this._request('POST', '/api/v1/vault/rotate-key', { body: {} }); }

  createPortal(input) { return this._request('POST', '/api/v1/portals', { body: input }); }
  unlockPortal(token, pin) { return this._request('POST', '/api/v1/portal/unlock', { body: { token, pin } }); }
  revokePortal(portalId) { return this._request('POST', `/api/v1/portals/${encodeURIComponent(portalId)}/revoke`, { body: {} }); }

  registerWebhook(input) { return this._request('POST', '/api/v1/webhooks', { body: input }); }
  rotateWebhookSecret(webhookId) { return this._request('POST', `/api/v1/webhooks/${encodeURIComponent(webhookId)}/rotate-secret`, { body: {} }); }
  testWebhook(webhookId) { return this._request('POST', `/api/v1/webhooks/${encodeURIComponent(webhookId)}/test`, { body: {} }); }
  createApiKey(input) { return this._request('POST', '/api/v1/api-keys', { body: input }); }

  verifyAuditChain() { return this._request('GET', '/api/v1/audit/verify'); }
  exportDomainsCsv() { return this._request('GET', '/api/v1/exports/domains.csv', { rawText: true }); }
  exportRuaSendersCsv(domain = null) {
    const q = domain ? `?domain=${encodeURIComponent(domain)}` : '';
    return this._request('GET', `/api/v1/exports/rua-senders.csv${q}`, { rawText: true });
  }
  exportExecutivePackHtml() { return this._request('GET', '/api/v1/exports/executive-pack.html', { rawText: true }); }
}

function verifyDeliverabilityCertificate(token, jwks) {
  return verifyEd25519Certificate(token, jwks, 'DMAR1');
}
function verifySpfCertificate(token, jwks) {
  return verifyEd25519Certificate(token, jwks, 'DMSP1');
}
function verifyDkimRotationCertificate(token, jwks) {
  return verifyEd25519Certificate(token, jwks, 'DMDK1');
}
function verifyPostureCertificate(token, jwks) {
  return verifyEd25519Certificate(token, jwks, 'DMPS1');
}

/**
 * Express middleware: enforces domain email-authentication compliance before sending email campaigns/releases.
 * Responds HTTP 451 (Unavailable For Legal/Policy Reasons) when gate returns BLOCK.
 */
function requireDomainDeliverabilityGate({
  client,
  resolveDomain = (req) => (req.params && req.params.domain) || (req.body && req.body.domain) || (req.headers && req.headers['x-sending-domain']),
  minScore = 75,
  requireEnforcement = false
} = {}) {
  return async function dmarcDeliverabilityGateMiddleware(req, res, next) {
    try {
      const domain = resolveDomain(req);
      if (!domain) {
        return res.status(400).json({ error: 'Sending domain required for deliverability gate', code: 'SENDING_DOMAIN_REQUIRED' });
      }
      const gate = await client.checkDeliverabilityGate(domain, { minScore, requireEnforcement });
      req.dmarcGate = gate;
      if (gate.decision !== 'ALLOW') {
        return res.status(451).json({
          error: `Domain "${gate.domain}" blocked by DMARCForge deliverability policy`,
          code: 'DELIVERABILITY_GATE_BLOCKED',
          gate
        });
      }
      return next();
    } catch (err) {
      return res.status(err.status || 502).json({ error: err.message, code: err.code || 'GATE_ERROR' });
    }
  };
}

/**
 * Express middleware: verifies incoming DMARCForge HMAC-SHA256 webhook signatures (dual-secret v1=/v0=).
 */
function dmarcForgeWebhookMiddleware({ secret, toleranceSeconds = 300 } = {}) {
  return function verifyIncomingDmarcWebhook(req, res, next) {
    const sigHeader = req.headers['x-dmarcforge-signature'];
    const rawBody = typeof req.rawBody === 'string'
      ? req.rawBody
      : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const check = verifyWebhookSignature(rawBody, sigHeader, secret, toleranceSeconds);
    if (!check.valid) {
      return res.status(401).json({ error: check.error, code: check.code });
    }
    req.dmarcWebhookVerified = check;
    return next();
  };
}

module.exports = {
  DMARCForgeClient,
  verifyEd25519Certificate,
  verifyDeliverabilityCertificate,
  verifySpfCertificate,
  verifyDkimRotationCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireDomainDeliverabilityGate,
  dmarcForgeWebhookMiddleware
};
