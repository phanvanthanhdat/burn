import { verifyCertificate } from '../src/security.js';

/**
 * PQCForge Official Zero-Dependency Node.js 18+ SDK.
 */
export class PqcForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:4135').replace(/\/+$/, '');
    this.apiKey = String(options.apiKey || '');
    this.timeoutMs = Number(options.timeoutMs || 10_000);
  }

  async _request(method, path, body, extraHeaders = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    timer.unref?.();
    try {
      const headers = {
        Accept: 'application/json',
        ...extraHeaders,
      };
      if (this.apiKey) headers['X-API-Key'] = this.apiKey;
      if (body !== undefined) headers['Content-Type'] = 'application/json';

      const resp = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });

      const contentType = resp.headers.get('content-type') || '';
      const data = contentType.includes('application/json') ? await resp.json() : await resp.text();
      if (!resp.ok) {
        const err = new Error(typeof data === 'object' && data?.error ? data.error : `HTTP ${resp.status}`);
        err.statusCode = resp.status;
        err.body = data;
        throw err;
      }
      return data;
    } finally {
      clearTimeout(timer);
    }
  }

  health() {
    return this._request('GET', '/health');
  }

  getJwks() {
    return this._request('GET', '/.well-known/jwks.json');
  }

  getSummary() {
    return this._request('GET', '/api/v1/summary');
  }

  validateOid(oid) {
    return this._request('POST', '/api/v1/validate/oid', { oid });
  }

  validateFips140(moduleId) {
    return this._request('POST', '/api/v1/validate/fips140', { moduleId });
  }

  validateLei(lei) {
    return this._request('POST', '/api/v1/validate/lei', { lei });
  }

  validateCbomRef(cbomRef) {
    return this._request('POST', '/api/v1/validate/cbom-ref', { cbomRef });
  }

  inspectX509(pem) {
    return this._request('POST', '/api/v1/inspect/x509', { pem });
  }

  listProfiles() {
    return this._request('GET', '/api/v1/profiles');
  }

  createProfile(payload) {
    return this._request('POST', '/api/v1/profiles', payload);
  }

  getCbom(profileId) {
    return this._request('GET', `/api/v1/profiles/${encodeURIComponent(profileId)}/cbom`);
  }

  addCbomAsset(profileId, asset) {
    return this._request('POST', `/api/v1/profiles/${encodeURIComponent(profileId)}/cbom/assets`, asset);
  }

  analyzeCbom(cbom) {
    return this._request('POST', '/api/v1/cbom/analyze', { cbom });
  }

  evaluateMosca(profileId, payload) {
    return this._request('POST', `/api/v1/profiles/${encodeURIComponent(profileId)}/mosca`, payload);
  }

  evaluateReleaseGate(profileId, payload) {
    return this._request('POST', `/api/v1/profiles/${encodeURIComponent(profileId)}/gates/release`, payload);
  }

  evaluateArtifactGate(profileId, payload) {
    return this._request('POST', `/api/v1/profiles/${encodeURIComponent(profileId)}/gates/artifact`, payload);
  }

  setReleaseFreeze(profileId, active, reason) {
    return this._request('POST', `/api/v1/profiles/${encodeURIComponent(profileId)}/gates/freeze`, { active, reason });
  }

  getControls(profileId) {
    return this._request('GET', `/api/v1/profiles/${encodeURIComponent(profileId)}/controls`);
  }

  updateControl(profileId, controlId, patch) {
    return this._request(
      'PUT',
      `/api/v1/profiles/${encodeURIComponent(profileId)}/controls/${encodeURIComponent(controlId)}`,
      patch
    );
  }

  issueWaiver(profileId, payload) {
    return this._request('POST', `/api/v1/profiles/${encodeURIComponent(profileId)}/waivers`, payload);
  }

  assessVendor(profileId, payload) {
    return this._request('POST', `/api/v1/profiles/${encodeURIComponent(profileId)}/vendors`, payload);
  }

  logIncident(profileId, payload) {
    return this._request('POST', `/api/v1/profiles/${encodeURIComponent(profileId)}/incidents`, payload);
  }

  generateAuditPack(profileId) {
    return this._request('POST', `/api/v1/profiles/${encodeURIComponent(profileId)}/audit-pack`, {});
  }

  sealVaultArtifact(payload) {
    return this._request('POST', '/api/v1/vault', payload);
  }

  decryptVaultArtifact(artifactId) {
    return this._request('GET', `/api/v1/vault/${encodeURIComponent(artifactId)}/decrypt`);
  }

  setVaultLegalHold(artifactId, legalHold) {
    return this._request('PATCH', `/api/v1/vault/${encodeURIComponent(artifactId)}/legal-hold`, { legalHold });
  }

  rotateVaultKek() {
    return this._request('POST', '/api/v1/vault/rotate-kek', {});
  }

  shredVaultArtifact(artifactId, totpCode) {
    return this._request('DELETE', `/api/v1/vault/${encodeURIComponent(artifactId)}`, { totpCode });
  }

  issuePortalToken(profileId, payload = {}) {
    return this._request('POST', `/api/v1/profiles/${encodeURIComponent(profileId)}/portal-tokens`, payload);
  }

  revokePortalToken(jti) {
    return this._request('POST', `/api/v1/portal-tokens/${encodeURIComponent(jti)}/revoke`, {});
  }

  getPortalView(token, pin) {
    return this._request('GET', '/api/v1/portal/view', undefined, {
      'X-Portal-Token': token,
      ...(pin ? { 'X-Portal-Pin': pin } : {}),
    });
  }

  verifyAuditChain() {
    return this._request('GET', '/api/v1/audit/verify');
  }

  verifyCertificateOnline(token, expectedPrefix) {
    return this._request('POST', '/api/v1/certs/verify', { token, expectedPrefix });
  }

  static verifyCertificateOffline(token, jwks, options = {}) {
    return verifyCertificate(token, jwks, options);
  }
}

export { verifyCertificate };
export default PqcForgeClient;
