'use strict';

const { verifyCertificateToken } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const {
  validateEuEedFacilityId,
  buildValidEedFacilityId,
  validatePeeringDbFacilityId,
  validateBacnetDeviceInstance,
  computeEedSustainabilityMetrics,
} = require('../src/dcsec-engine');

class DCSecForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:4158').replace(/\/$/, '');
    this.apiKey = options.apiKey || '';
    this.fetchImpl = options.fetch || globalThis.fetch;
  }

  async _request(method, path, body, auth = true) {
    const headers = { 'Content-Type': 'application/json' };
    if (auth && this.apiKey) headers['X-API-Key'] = this.apiKey;
    const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
    if (!res.ok) {
      const err = new Error(
        (parsed && parsed.error && parsed.error.message) || `DCSecForge API ${method} ${path} failed (${res.status})`
      );
      err.status = res.status;
      err.code = parsed && parsed.error ? parsed.error.code : 'API_ERROR';
      err.body = parsed;
      throw err;
    }
    return parsed;
  }

  health() {
    return this._request('GET', '/api/health', undefined, false);
  }

  getJwks() {
    return this._request('GET', '/.well-known/jwks.json', undefined, false);
  }

  getOverview() {
    return this._request('GET', '/api/overview');
  }

  listFacilities() {
    return this._request('GET', '/api/facilities');
  }

  registerFacility(input) {
    return this._request('POST', '/api/facilities', input);
  }

  certifyFacility(facilityId) {
    return this._request('POST', `/api/facilities/${encodeURIComponent(facilityId)}/certify`, {});
  }

  recordEedReport(input) {
    return this._request('POST', '/api/eed', input);
  }

  registerSubsystem(input) {
    return this._request('POST', '/api/subsystems', input);
  }

  certifySubsystem(subsystemId) {
    return this._request('POST', `/api/subsystems/${encodeURIComponent(subsystemId)}/certify`, {});
  }

  submitFirmwareRelease(input) {
    return this._request('POST', '/api/firmware', input);
  }

  approveFirmwareRelease(firmwareId) {
    return this._request('POST', `/api/firmware/${encodeURIComponent(firmwareId)}/approve`, {});
  }

  setChangeFreeze(active, reason) {
    return this._request('POST', '/api/governance/change-freeze', { active: Boolean(active), reason });
  }

  logIncident(input) {
    return this._request('POST', '/api/incidents', input);
  }

  updateControl(facilityId, controlId, patch) {
    return this._request(
      'PATCH',
      `/api/controls/${encodeURIComponent(facilityId)}/${encodeURIComponent(controlId)}`,
      patch
    );
  }

  runRadarSweep() {
    return this._request('POST', '/api/radar/sweep', {});
  }

  storeVaultEvidence(input) {
    return this._request('POST', '/api/vault', input);
  }

  decryptVaultEvidence(recordId) {
    return this._request('POST', `/api/vault/${encodeURIComponent(recordId)}/decrypt`, {});
  }

  rotateVaultKek() {
    return this._request('POST', '/api/vault/rotate-kek', {});
  }

  verifyCertificate(token) {
    return this._request('POST', '/api/certificates/verify', { token }, false);
  }

  getPortalSummary(portalToken) {
    return this._request('GET', `/api/portal/${encodeURIComponent(portalToken)}/summary`, undefined, false);
  }
}

function verifyCertificateOffline(token, jwks) {
  return verifyCertificateToken(token, jwks);
}

module.exports = {
  DCSecForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  validateEuEedFacilityId,
  buildValidEedFacilityId,
  validatePeeringDbFacilityId,
  validateBacnetDeviceInstance,
  computeEedSustainabilityMetrics,
};
