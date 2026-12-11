'use strict';

const crypto = require('node:crypto');
const { verifyCertificateOffline } = require('../src/security');
const {
  validateFedRampPackageId,
  validate3paoAccreditation,
  categorizeFips199,
  evaluatePoamSla,
  evaluateFipsModule,
} = require('../src/fedramp-engine');

class FedRAMPForgeClient {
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
  listPackages() { return this._request('GET', '/api/packages'); }
  registerPackage(input) { return this._request('POST', '/api/packages', input); }
  getControls(packageId) { return this._request('GET', `/api/packages/${encodeURIComponent(packageId)}/controls`); }
  updateControl(packageId, controlId, input) {
    return this._request('PUT', `/api/packages/${encodeURIComponent(packageId)}/controls/${encodeURIComponent(controlId)}`, input);
  }
  certifyAto(packageId, input = {}) {
    return this._request('POST', `/api/packages/${encodeURIComponent(packageId)}/certify-ato`, input);
  }
  attestConMon(packageId, input = {}) {
    return this._request('POST', `/api/packages/${encodeURIComponent(packageId)}/attest-conmon`, input);
  }
  getOscalConMon(packageId) {
    return this._request('GET', `/api/packages/${encodeURIComponent(packageId)}/oscal-conmon`);
  }
  getFedRampGate(packageId) {
    return this._request('GET', `/api/packages/${encodeURIComponent(packageId)}/fedramp-gate`);
  }
  recordScan(input) { return this._request('POST', '/api/scans', input); }
  createPoam(input) { return this._request('POST', '/api/poams', input); }
  closePoam(poamId, input) { return this._request('POST', `/api/poams/${encodeURIComponent(poamId)}/close`, input); }
  createDeviation(input) { return this._request('POST', '/api/deviations', input); }
  approveDeviation(drId, input = {}) { return this._request('POST', `/api/deviations/${encodeURIComponent(drId)}/approve`, input); }
  createScr(input) { return this._request('POST', '/api/scrs', input); }
  approveScr(scrId, input = {}) { return this._request('POST', `/api/scrs/${encodeURIComponent(scrId)}/approve`, input); }
  registerCryptoModule(input) { return this._request('POST', '/api/crypto', input); }
  attestCryptoModule(cryptoId) { return this._request('POST', `/api/crypto/${encodeURIComponent(cryptoId)}/attest`, {}); }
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

// Offline Ed25519 Certificate Verifiers
const verifyAtoCertificate = (cert, jwks) => verifyCertificateOffline(cert, 'FRAT1', jwks);
const verifyConMonCertificate = (cert, jwks) => verifyCertificateOffline(cert, 'FRCM1', jwks);
const verifyPoamCertificate = (cert, jwks) => verifyCertificateOffline(cert, 'FRPO1', jwks);
const verifyDeviationCertificate = (cert, jwks) => verifyCertificateOffline(cert, 'FRDR1', jwks);
const verifyScrCertificate = (cert, jwks) => verifyCertificateOffline(cert, 'FRSC1', jwks);
const verifyCryptoCertificate = (cert, jwks) => verifyCertificateOffline(cert, 'FRCR1', jwks);
const verifyWaiverCertificate = (cert, jwks) => verifyCertificateOffline(cert, 'FRWA1', jwks);
const verifyPostureCertificate = (cert, jwks) => verifyCertificateOffline(cert, 'FRPR1', jwks);

// Express Middleware: FedRAMP ATO / ConMon Release Gate (HTTP 451 Blocked, 423 PMO Freeze)
function requireFedRampAuthorized({ baseUrl, apiKey, packageId }) {
  const client = new FedRAMPForgeClient({ baseUrl, apiKey });
  return async function fedRampGateMiddleware(req, res, next) {
    try {
      const targetPkg = typeof packageId === 'function' ? packageId(req) : packageId;
      const gate = await client.getFedRampGate(targetPkg);
      req.fedrampGate = gate;
      if (gate.frozen) {
        res.status(423).json({ error: 'FedRAMP PMO / Agency AO Freeze active', code: 'GLOBAL_PMO_FREEZE_ACTIVE', gate });
        return;
      }
      if (gate.decision !== 'PASS') {
        res.status(451).json({
          error: `FedRAMP ConMon Gate BLOCKED for ${gate.fedrampId}`,
          code: 'FEDRAMP_CONMON_BLOCKED',
          gate,
        });
        return;
      }
      next();
    } catch (err) {
      res.status(err.status || 502).json({ error: err.message, code: err.code || 'FEDRAMP_GATE_ERROR' });
    }
  };
}

// Express Middleware: Dual-Secret HMAC-SHA256 Webhook Verifier (HTTP 401 on mismatch)
function fedRampForgeWebhookMiddleware({ secret, previousSecret = null, maxSkewSeconds = 300 }) {
  return function verifyFedRampWebhook(req, res, next) {
    const header = String((req.headers && req.headers['x-fedrampforge-signature']) || '');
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
      res.status(401).json({ error: 'Invalid FedRAMPForge webhook HMAC signature', code: 'WEBHOOK_SIGNATURE_INVALID' });
      return;
    }
    next();
  };
}

module.exports = {
  FedRAMPForgeClient,
  validateFedRampPackageId,
  validate3paoAccreditation,
  categorizeFips199,
  evaluatePoamSla,
  evaluateFipsModule,
  verifyAtoCertificate,
  verifyConMonCertificate,
  verifyPoamCertificate,
  verifyDeviationCertificate,
  verifyScrCertificate,
  verifyCryptoCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  requireFedRampAuthorized,
  fedRampForgeWebhookMiddleware,
};
