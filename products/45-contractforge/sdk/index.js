'use strict';

const { verifyEd25519Certificate } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');

class ContractForgeClient {
  constructor({ baseUrl, apiKey, actorEmail = null } = {}) {
    if (!baseUrl) throw new Error('ContractForgeClient requires baseUrl');
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey || '';
    this.actorEmail = actorEmail || null;
  }

  async _request(method, endpoint, { body = null, query = null, expectText = false, actorEmail = null } = {}) {
    const url = new URL(`${this.baseUrl}${endpoint}`);
    if (query) {
      for (const [k, v] of Object.entries(query)) {
        if (v !== undefined && v !== null && v !== '') {
          url.searchParams.set(k, String(v));
        }
      }
    }
    const headers = {};
    if (this.apiKey) headers.Authorization = `Bearer ${this.apiKey}`;
    const effectiveActor = actorEmail || this.actorEmail;
    if (effectiveActor) headers['X-Actor-Email'] = effectiveActor;
    if (body !== null) headers['Content-Type'] = 'application/json';

    const res = await fetch(url.toString(), {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined
    });

    if (expectText) {
      // Preserve exact raw UTF-8 BOM (0xEF 0xBB 0xBF) instead of WHATWG res.text() BOM stripping
      const rawBuf = Buffer.from(await res.arrayBuffer());
      const text = rawBuf.toString('utf8');
      if (!res.ok) {
        const err = new Error(`ContractForge HTTP ${res.status}: ${text}`);
        err.status = res.status;
        throw err;
      }
      return text;
    }

    const json = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(json.error || `ContractForge HTTP ${res.status}`);
      err.status = res.status;
      err.code = json.code || 'HTTP_ERROR';
      err.details = json.details || null;
      throw err;
    }
    return json;
  }

  health() { return this._request('GET', '/health'); }
  getJwks() { return this._request('GET', '/.well-known/jwks.json'); }
  getSummary(asOfDate = null) { return this._request('GET', '/api/summary', { query: { asOfDate } }); }
  certifyPosture(asOfDate = null) { return this._request('POST', '/api/posture/certify', { body: { asOfDate } }); }

  listPlaybook() { return this._request('GET', '/api/playbook'); }
  upsertPlaybookRule(rule) { return this._request('POST', '/api/playbook', { body: rule }); }
  analyzeClause(payload) { return this._request('POST', '/api/playbook/analyze', { body: payload }); }

  listContracts(filters = {}) { return this._request('GET', '/api/contracts', { query: filters }); }
  getContract(contractId) { return this._request('GET', `/api/contracts/${encodeURIComponent(contractId)}`); }
  createContract(payload, actorEmail = null) { return this._request('POST', '/api/contracts', { body: payload, actorEmail }); }
  addContractVersion(contractId, payload, actorEmail = null) { return this._request('POST', `/api/contracts/${encodeURIComponent(contractId)}/versions`, { body: payload, actorEmail }); }
  diffContractVersions(contractId, fromVersion, toVersion) { return this._request('GET', `/api/contracts/${encodeURIComponent(contractId)}/diff`, { query: { from: fromVersion, to: toVersion } }); }

  submitRedline(contractId, payload, actorEmail = null) { return this._request('POST', `/api/contracts/${encodeURIComponent(contractId)}/redlines`, { body: payload, actorEmail }); }
  listRedlines(filters = {}) { return this._request('GET', '/api/redlines', { query: filters }); }
  resolveRedline(proposalId, payload, actorEmail = null) { return this._request('POST', `/api/redlines/${encodeURIComponent(proposalId)}/resolve`, { body: payload, actorEmail }); }

  approveDeviation(contractId, payload, actorEmail = null) { return this._request('POST', `/api/contracts/${encodeURIComponent(contractId)}/approve`, { body: payload, actorEmail }); }
  executeContract(contractId, payload = {}, actorEmail = null) { return this._request('POST', `/api/contracts/${encodeURIComponent(contractId)}/execute`, { body: payload, actorEmail }); }
  triggerKillSwitch(contractId, payload = {}, actorEmail = null) { return this._request('POST', `/api/contracts/${encodeURIComponent(contractId)}/kill-switch`, { body: payload, actorEmail }); }

  getRenewalRadar(filters = {}) { return this._request('GET', '/api/radar/renewals', { query: filters }); }
  runRadarSweep(payload = {}) { return this._request('POST', '/api/radar/sweep', { body: payload }); }

  listObligations(filters = {}) { return this._request('GET', '/api/obligations', { query: filters }); }
  createObligation(payload) { return this._request('POST', '/api/obligations', { body: payload }); }
  fulfillObligation(obligationId, evidenceNote, actorEmail = null) { return this._request('POST', `/api/obligations/${encodeURIComponent(obligationId)}/fulfill`, { body: { evidenceNote }, actorEmail }); }

  evaluateDealGate(payload) { return this._request('POST', '/api/gate/evaluate', { body: payload }); }

  listVaultDocuments() { return this._request('GET', '/api/vault/documents'); }
  storeVaultDocument(payload) { return this._request('POST', '/api/vault/documents', { body: payload }); }
  revealVaultDocument(docId, reason) { return this._request('POST', `/api/vault/documents/${encodeURIComponent(docId)}/reveal`, { body: { reason } }); }
  rotateVaultKey() { return this._request('POST', '/api/vault/rotate-key', { body: {} }); }

  listPortals() { return this._request('GET', '/api/portals'); }
  createPortal(payload) { return this._request('POST', '/api/portals', { body: payload }); }
  revokePortal(portalId) { return this._request('POST', `/api/portals/${encodeURIComponent(portalId)}/revoke`, { body: {} }); }
  viewPortalAsCounterparty(token, pin) { return this._request('POST', '/api/portal/view', { body: { token, pin } }); }
  submitPortalRedline(token, pin, payload) { return this._request('POST', '/api/portal/redlines', { body: { token, pin, ...payload } }); }

  listCertificates() { return this._request('GET', '/api/certificates'); }
  rotateSigningKey() { return this._request('POST', '/api/keys/rotate-signing', { body: {} }); }
  createApiKey(payload) { return this._request('POST', '/api/keys', { body: payload }); }

  listWebhooks() { return this._request('GET', '/api/webhooks'); }
  registerWebhook(payload) { return this._request('POST', '/api/webhooks', { body: payload }); }
  rotateWebhookSecret(webhookId) { return this._request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/rotate`, { body: {} }); }
  testWebhook(webhookId) { return this._request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/test`, { body: {} }); }

  exportContractsCsv(asOfDate = null) { return this._request('GET', '/api/exports/contracts.csv', { query: { asOfDate }, expectText: true }); }
  exportObligationsCsv(asOfDate = null) { return this._request('GET', '/api/exports/obligations.csv', { query: { asOfDate }, expectText: true }); }
  exportRenewalsCsv(asOfDate = null) { return this._request('GET', '/api/exports/renewals.csv', { query: { asOfDate }, expectText: true }); }
  exportBoardPackHtml(asOfDate = null) { return this._request('GET', '/api/exports/board-pack.html', { query: { asOfDate }, expectText: true }); }
  exportForensicBundle(asOfDate = null) { return this._request('GET', '/api/exports/forensic.json', { query: { asOfDate } }); }
  getAudit() { return this._request('GET', '/api/audit'); }
}

function verifyLegalApprovalCertOffline(token, jwksOrKey) {
  return verifyEd25519Certificate(token, jwksOrKey, 'CTLA1');
}

function verifyObligationCertOffline(token, jwksOrKey) {
  return verifyEd25519Certificate(token, jwksOrKey, 'CTOB1');
}

function verifyRenewalKillSwitchCertOffline(token, jwksOrKey) {
  return verifyEd25519Certificate(token, jwksOrKey, 'CTRN1');
}

function verifyPostureCertOffline(token, jwksOrKey) {
  return verifyEd25519Certificate(token, jwksOrKey, 'CTPS1');
}

function contractForgeWebhookMiddleware({ secret, toleranceSeconds = 300 } = {}) {
  return (req, res, next) => {
    const sig = req.headers['x-contractforge-signature'];
    const rawBody = typeof req.rawBody === 'string'
      ? req.rawBody
      : typeof req.body === 'string'
        ? req.body
        : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(rawBody, sig, secret, toleranceSeconds);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: check.error, code: check.code }));
      return;
    }
    req.contractForgeWebhook = check;
    next();
  };
}

/**
 * Express/Connect middleware enforcing Deal/Contract Gate before customer tenant provisioning.
 * Returns HTTP 451 Unavailable For Legal Reasons when contract is blocked.
 */
function requireContractCleared({ client, contractIdResolver, requireExecuted = true, maxRiskScore = 60 } = {}) {
  return async (req, res, next) => {
    try {
      const contractId = typeof contractIdResolver === 'function'
        ? contractIdResolver(req)
        : (req.headers['x-contract-id'] || req.query?.contractId || req.body?.contractId);
      if (!contractId) {
        res.statusCode = 451;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(JSON.stringify({ error: 'Missing contractId for legal clearance gate', code: 'CONTRACT_GATE_MISSING_ID' }));
        return;
      }
      const gate = await client.evaluateDealGate({ contractId, requireExecuted, maxRiskScore });
      req.contractForgeGate = gate;
      if (gate.decision === 'BLOCK') {
        res.statusCode = 451;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(JSON.stringify({
          error: 'Provisioning blocked by ContractForge Legal Gate',
          code: 'LEGAL_CLEARANCE_BLOCKED',
          gate
        }));
        return;
      }
      next();
    } catch (err) {
      res.statusCode = 502;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: err.message || 'ContractForge gate lookup failed', code: 'CONTRACT_GATE_ERROR' }));
    }
  };
}

module.exports = {
  ContractForgeClient,
  verifyEd25519Certificate,
  verifyLegalApprovalCertOffline,
  verifyObligationCertOffline,
  verifyRenewalKillSwitchCertOffline,
  verifyPostureCertOffline,
  verifyWebhookSignature,
  contractForgeWebhookMiddleware,
  requireContractCleared
};
