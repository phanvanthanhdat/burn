'use strict';

const crypto = require('node:crypto');
const { verifyCertificateOffline } = require('../src/security');
const {
  validateNpi,
  validateEin,
  classifyHipaaEntity,
  scanForPhiIdentifiers,
  scoreSraRisk,
  lintBaaClauses,
  adjudicateBreachLoProCo,
  evaluateRestoreDrill,
} = require('../src/hipaa-engine');

class HIPAAForgeClient {
  constructor({ baseUrl, apiKey }) {
    if (!baseUrl) throw new Error('baseUrl is required');
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey || '';
  }

  async _request(method, route, body = undefined, extraHeaders = {}) {
    const headers = { ...extraHeaders };
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    let payload;
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      payload = JSON.stringify(body);
    }
    const res = await fetch(`${this.baseUrl}${route}`, { method, headers, body: payload });
    const text = await res.text();
    let parsed;
    try {
      parsed = text ? JSON.parse(text) : {};
    } catch {
      parsed = { raw: text };
    }
    if (!res.ok) {
      const err = new Error(parsed.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = parsed.code;
      err.body = parsed;
      throw err;
    }
    return parsed;
  }

  getHealth() { return this._request('GET', '/health'); }
  getJwks() { return this._request('GET', '/.well-known/jwks.json'); }
  getOverview() { return this._request('GET', '/api/overview'); }
  listEntities() { return this._request('GET', '/api/entities'); }
  registerEntity(input) { return this._request('POST', '/api/entities', input); }
  getControls(entityId) { return this._request('GET', `/api/entities/${encodeURIComponent(entityId)}/controls`); }
  updateControl(entityId, controlId, input) {
    return this._request('PUT', `/api/entities/${encodeURIComponent(entityId)}/controls/${encodeURIComponent(controlId)}`, input);
  }
  certifySra(entityId, input = {}) {
    return this._request('POST', `/api/entities/${encodeURIComponent(entityId)}/certify-sra`, input);
  }
  getHipaaGate(entityId) {
    return this._request('GET', `/api/entities/${encodeURIComponent(entityId)}/hipaa-gate`);
  }
  getOcrProtocol(entityId) {
    return this._request('GET', `/api/entities/${encodeURIComponent(entityId)}/ocr-protocol`);
  }
  createRisk(input) { return this._request('POST', '/api/risks', input); }
  closeRisk(riskId, input) { return this._request('POST', `/api/risks/${encodeURIComponent(riskId)}/close`, input); }
  createBaa(input) { return this._request('POST', '/api/baas', input); }
  executeBaa(baaId, input = {}) { return this._request('POST', `/api/baas/${encodeURIComponent(baaId)}/execute`, input); }
  reportBreach(input) { return this._request('POST', '/api/breaches', input); }
  certifyBreach(breachId, input = {}) { return this._request('POST', `/api/breaches/${encodeURIComponent(breachId)}/certify`, input); }
  recordAccessReview(input) { return this._request('POST', '/api/access-reviews', input); }
  attestAccessReview(reviewId) { return this._request('POST', `/api/access-reviews/${encodeURIComponent(reviewId)}/attest`, {}); }
  recordRestoreDrill(input) { return this._request('POST', '/api/restore-drills', input); }
  certifyRestoreDrill(drillId) { return this._request('POST', `/api/restore-drills/${encodeURIComponent(drillId)}/certify`, {}); }
  createWaiver(input) { return this._request('POST', '/api/waivers', input); }
  approveWaiver(waiverId) { return this._request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/approve`, {}); }
  setGlobalFreeze(active, reason) { return this._request('POST', '/api/governance/freeze', { active, reason }); }
  runPostureRadar(force = false) { return this._request('POST', '/api/radar/run', { force }); }
  rotateSigningKeys() { return this._request('POST', '/api/keys/rotate', {}); }
  storeVaultDoc(input) { return this._request('POST', '/api/vault', input); }
  decryptVaultDoc(docId) { return this._request('POST', `/api/vault/${encodeURIComponent(docId)}/decrypt`, {}); }
  createPortalInvite(input) { return this._request('POST', '/api/portal/invites', input); }
  revokePortalInvite(inviteId) { return this._request('POST', `/api/portal/invites/${encodeURIComponent(inviteId)}/revoke`, {}); }
}

// 8 Offline Native Ed25519 Certificate Verifiers
const verifySraCertificate = (cert, jwks) => verifyCertificateOffline(cert, 'HPRA1', jwks);
const verifyBaaCertificate = (cert, jwks) => verifyCertificateOffline(cert, 'HPBA1', jwks);
const verifyBreachCertificate = (cert, jwks) => verifyCertificateOffline(cert, 'HPBR1', jwks);
const verifyRiskCloseoutCertificate = (cert, jwks) => verifyCertificateOffline(cert, 'HPRM1', jwks);
const verifyAccessReviewCertificate = (cert, jwks) => verifyCertificateOffline(cert, 'HPMN1', jwks);
const verifyRestoreDrillCertificate = (cert, jwks) => verifyCertificateOffline(cert, 'HPDR1', jwks);
const verifyWaiverCertificate = (cert, jwks) => verifyCertificateOffline(cert, 'HPWA1', jwks);
const verifyPostureCertificate = (cert, jwks) => verifyCertificateOffline(cert, 'HPPR1', jwks);

// Express Middleware: HIPAA ePHI Release / Deployment Gate (HTTP 451 Blocked, HTTP 423 HHS OCR Freeze)
function requireHipaaCompliant({ baseUrl, apiKey, entityId }) {
  const client = new HIPAAForgeClient({ baseUrl, apiKey });
  return async function hipaaGateMiddleware(req, res, next) {
    try {
      const targetId = typeof entityId === 'function' ? entityId(req) : entityId;
      const gate = await client.getHipaaGate(targetId);
      req.hipaaGate = gate;
      if (gate.frozen) {
        res.status(423).json({ error: 'HHS OCR Investigation Freeze active', code: 'GLOBAL_OCR_FREEZE_ACTIVE', gate });
        return;
      }
      if (gate.decision !== 'PASS') {
        res.status(451).json({
          error: `HIPAA Security Rule Gate BLOCKED for ${gate.entityName}`,
          code: 'HIPAA_COMPLIANCE_BLOCKED',
          gate,
        });
        return;
      }
      next();
    } catch (err) {
      res.status(err.status || 502).json({ error: err.message, code: err.code || 'HIPAA_GATE_ERROR' });
    }
  };
}

// Express Middleware: Dual-Secret HMAC-SHA256 Webhook Verifier (HTTP 401 on invalid signature or stale timestamp)
function hipaaForgeWebhookMiddleware({ secret, previousSecret = null, maxSkewSeconds = 300 }) {
  return function verifyHipaaWebhook(req, res, next) {
    const header = String((req.headers && req.headers['x-hipaaforge-signature']) || '');
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const parts = Object.fromEntries(
      header
        .split(',')
        .map((p) => p.trim().split('='))
        .filter((kv) => kv.length === 2)
    );
    const ts = Number(parts.t);
    if (!Number.isFinite(ts) || Math.abs(Math.floor(Date.now() / 1000) - ts) > maxSkewSeconds) {
      res.status(401).json({ error: 'Invalid or expired webhook timestamp', code: 'WEBHOOK_TIMESTAMP_INVALID' });
      return;
    }
    const candidates = [secret, previousSecret].filter(Boolean);
    const providedSigs = [parts.v1, parts.v1_prev].filter(Boolean);
    let matched = false;
    for (const sec of candidates) {
      const expectedHex = crypto.createHmac('sha256', sec).update(`${parts.t}.${rawBody}`).digest('hex');
      const expectedBuf = Buffer.from(expectedHex, 'hex');
      for (const sig of providedSigs) {
        const sigBuf = Buffer.from(sig, 'hex');
        if (sigBuf.length === expectedBuf.length && crypto.timingSafeEqual(sigBuf, expectedBuf)) {
          matched = true;
          break;
        }
      }
      if (matched) break;
    }
    if (!matched) {
      res.status(401).json({ error: 'Invalid HIPAAForge webhook HMAC signature', code: 'WEBHOOK_SIGNATURE_INVALID' });
      return;
    }
    next();
  };
}

module.exports = {
  HIPAAForgeClient,
  validateNpi,
  validateEin,
  classifyHipaaEntity,
  scanForPhiIdentifiers,
  scoreSraRisk,
  lintBaaClauses,
  adjudicateBreachLoProCo,
  evaluateRestoreDrill,
  verifySraCertificate,
  verifyBaaCertificate,
  verifyBreachCertificate,
  verifyRiskCloseoutCertificate,
  verifyAccessReviewCertificate,
  verifyRestoreDrillCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  requireHipaaCompliant,
  hipaaForgeWebhookMiddleware,
};
