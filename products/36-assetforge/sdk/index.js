'use strict';

const { verifyEd25519Certificate } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');

class AssetForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3636').replace(/\/$/, '');
    this.apiKey = options.apiKey || '';
    this.timeoutMs = Number(options.timeoutMs) || 8000;
  }

  async _request(method, endpoint, body = undefined, expectRawText = false) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    const headers = {};
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    let payload;
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      payload = JSON.stringify(body);
    }
    try {
      const res = await fetch(`${this.baseUrl}${endpoint}`, {
        method,
        headers,
        body: payload,
        signal: controller.signal
      });
      const buf = Buffer.from(await res.arrayBuffer());
      const text = buf.toString('utf8');
      if (!res.ok) {
        let parsed = null;
        try { parsed = JSON.parse(text); } catch { /* ignore */ }
        const err = new Error((parsed && parsed.error) || `AssetForge HTTP ${res.status}`);
        err.statusCode = res.status;
        err.code = parsed && parsed.code;
        throw err;
      }
      if (expectRawText) return text;
      return text ? JSON.parse(text) : {};
    } finally {
      clearTimeout(timer);
    }
  }

  health() { return this._request('GET', '/api/health'); }
  getJwks() { return this._request('GET', '/.well-known/jwks.json'); }
  getPublicPosture() { return this._request('GET', '/api/public/posture'); }
  getDashboard() { return this._request('GET', '/api/dashboard'); }
  listEmployees() { return this._request('GET', '/api/employees'); }
  createEmployee(input) { return this._request('POST', '/api/employees', input); }

  listAssets(query = {}) {
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(query)) {
      if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
    }
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this._request('GET', `/api/assets${suffix}`);
  }
  getAsset(id) { return this._request('GET', `/api/assets/${encodeURIComponent(id)}`); }
  createAsset(input) { return this._request('POST', '/api/assets', input); }
  assignAsset(id, input) { return this._request('POST', `/api/assets/${encodeURIComponent(id)}/assign`, input); }
  updateEndpointPosture(id, input) { return this._request('POST', `/api/assets/${encodeURIComponent(id)}/posture`, input); }
  grantComplianceException(id, input) { return this._request('POST', `/api/assets/${encodeURIComponent(id)}/exception`, input); }
  certifyWipe(id, input) { return this._request('POST', `/api/assets/${encodeURIComponent(id)}/wipe`, input); }
  reportLostStolen(id, input) { return this._request('POST', `/api/assets/${encodeURIComponent(id)}/lost-stolen`, input); }
  getAssetCustody(id) { return this._request('GET', `/api/assets/${encodeURIComponent(id)}/custody`); }

  listOffboarding() { return this._request('GET', '/api/offboarding'); }
  startOffboarding(input) { return this._request('POST', '/api/offboarding/start', input); }
  recordReturnShipment(caseId, assetId, input) {
    return this._request('POST', `/api/offboarding/${encodeURIComponent(caseId)}/assets/${encodeURIComponent(assetId)}/ship`, input);
  }
  receiveReturnedAsset(caseId, assetId, input) {
    return this._request('POST', `/api/offboarding/${encodeURIComponent(caseId)}/assets/${encodeURIComponent(assetId)}/receive`, input);
  }
  approveBuyout(caseId, assetId, input) {
    return this._request('POST', `/api/offboarding/${encodeURIComponent(caseId)}/assets/${encodeURIComponent(assetId)}/buyout`, input);
  }

  getCompliancePolicy() { return this._request('GET', '/api/compliance/policy'); }
  updateCompliancePolicy(input) { return this._request('PUT', '/api/compliance/policy', input); }
  signComplianceSnapshot() { return this._request('POST', '/api/compliance/snapshot', {}); }
  runGovernanceSweep(input = {}) { return this._request('POST', '/api/governance/sweep', input); }

  listCertificates() { return this._request('GET', '/api/certificates'); }
  verifyCertificateOnline(certificate, expectedTyp = null) {
    return this._request('POST', '/api/certificates/verify', { certificate, expectedTyp });
  }
  rotateJwks() { return this._request('POST', '/api/jwks/rotate', {}); }

  listVaultItems() { return this._request('GET', '/api/vault'); }
  storeVaultItem(input) { return this._request('POST', '/api/vault', input); }
  decryptVaultItem(id) { return this._request('POST', `/api/vault/${encodeURIComponent(id)}/decrypt`, {}); }
  rotateVaultKey() { return this._request('POST', '/api/vault/rotate-key', {}); }

  createPortalLink(input) { return this._request('POST', '/api/portal-links', input); }
  revokePortalLink(id) { return this._request('POST', `/api/portal-links/${encodeURIComponent(id)}/revoke`, {}); }

  verifyAuditChain() { return this._request('GET', '/api/audit/verify'); }
  exportAssetsCsv() { return this._request('GET', '/api/exports/assets.csv', undefined, true); }
  exportOffboardingCsv() { return this._request('GET', '/api/exports/offboarding.csv', undefined, true); }
  exportSoc2PackHtml() { return this._request('GET', '/api/exports/soc2-pack.html', undefined, true); }
  exportForensicBundle() { return this._request('GET', '/api/exports/forensic-bundle.json'); }
}

function verifyHandoverCertificateOffline(certString, jwks) {
  return verifyEd25519Certificate(certString, jwks, 'AFHC1');
}

function verifyWipeCertificateOffline(certString, jwks) {
  return verifyEd25519Certificate(certString, jwks, 'AFWC1');
}

function verifyComplianceSnapshotOffline(certString, jwks) {
  return verifyEd25519Certificate(certString, jwks, 'AFCC1');
}

function requireCompliantDevice(client, options = {}) {
  const headerName = String(options.serialHeader || 'x-device-serial').toLowerCase();
  const allowExempt = options.allowExempt !== false;
  return async function assetForgeDeviceGuard(req, res, next) {
    try {
      const serial = String((req.headers && req.headers[headerName]) || '').trim().toUpperCase();
      if (!serial) {
        return res.status(401).json({ error: `Missing ${headerName} header`, code: 'DEVICE_SERIAL_REQUIRED' });
      }
      const { assets } = await client.listAssets({ q: serial });
      const matched = (assets || []).find((a) => String(a.serialNumber || '').toUpperCase() === serial);
      if (!matched) {
        return res.status(403).json({ error: 'Unregistered corporate hardware device', code: 'DEVICE_UNKNOWN' });
      }
      const allowedStatuses = allowExempt ? ['COMPLIANT', 'EXEMPT'] : ['COMPLIANT'];
      if (!matched.compliance || !allowedStatuses.includes(matched.compliance.status)) {
        return res.status(403).json({
          error: 'Endpoint failed corporate MDM/Encryption compliance policy',
          code: 'DEVICE_NON_COMPLIANT',
          complianceStatus: matched.compliance ? matched.compliance.status : 'UNKNOWN',
          violations: matched.compliance ? matched.compliance.violations : []
        });
      }
      req.assetForgeDevice = matched;
      return next();
    } catch (err) {
      return res.status(502).json({ error: err.message, code: 'ASSETFORGE_UNAVAILABLE' });
    }
  };
}

function assetForgeWebhookMiddleware(secret, toleranceSec = 300) {
  return function verifyAssetForgeWebhook(req, res, next) {
    const rawBody = req.rawBody !== undefined ? req.rawBody : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const check = verifyWebhookSignature(rawBody, req.headers || {}, secret, toleranceSec);
    if (!check.valid) {
      return res.status(401).json({ error: 'Invalid AssetForge webhook signature', code: check.reason });
    }
    req.assetForgeWebhook = check;
    return next();
  };
}

module.exports = {
  AssetForgeClient,
  verifyHandoverCertificateOffline,
  verifyWipeCertificateOffline,
  verifyComplianceSnapshotOffline,
  verifyWebhookSignature,
  requireCompliantDevice,
  assetForgeWebhookMiddleware
};
