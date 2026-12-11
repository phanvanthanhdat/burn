import { verifyCertificate } from '../src/security.js';
import {
  validateAtexCertificate,
  validateDoeH2HubOrFrsId,
  validateEicCode,
  validateElectrolyzerAssetId,
  validateHrsStationId,
  validateSaeJ2601Profile,
} from '../src/h2sec-engine.js';

/**
 * Official Zero-Dependency H2SecForge JavaScript / TypeScript SDK
 * + Express/Connect 423/451 Release-Gate Middleware & Offline JWKS Verifier.
 */
export class H2SecForgeClient {
  constructor({ baseUrl, apiKey }) {
    if (!baseUrl) throw new Error('baseUrl is required');
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.apiKey = apiKey || '';
  }

  async _request(method, path, body) {
    const headers = { Accept: 'application/json' };
    if (this.apiKey) headers['x-api-key'] = this.apiKey;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data;
    try {
      data = JSON.parse(text);
    } catch {
      data = { raw: text };
    }
    return { status: res.status, ok: res.ok, data };
  }

  health() { return this._request('GET', '/health'); }
  getJwks() { return this._request('GET', '/.well-known/jwks.json'); }
  getOverview() { return this._request('GET', '/api/v1/overview'); }
  listFacilities() { return this._request('GET', '/api/v1/facilities'); }
  registerFacility(input) { return this._request('POST', '/api/v1/facilities', input); }
  evaluateSafetyGate(facilityId, input) { return this._request('POST', `/api/v1/facilities/${encodeURIComponent(facilityId)}/safety-gate`, input); }
  evaluateFirmwareGate(facilityId, input) { return this._request('POST', `/api/v1/facilities/${encodeURIComponent(facilityId)}/firmware-gate`, input); }
  verifyRfnboBatch(facilityId, input) { return this._request('POST', `/api/v1/facilities/${encodeURIComponent(facilityId)}/rfnbo-batches`, input); }
  declareIncident(facilityId, input) { return this._request('POST', `/api/v1/facilities/${encodeURIComponent(facilityId)}/incidents`, input); }
  getControls(facilityId) { return this._request('GET', `/api/v1/facilities/${encodeURIComponent(facilityId)}/controls`); }
  assessControl(facilityId, controlId, input) { return this._request('PATCH', `/api/v1/facilities/${encodeURIComponent(facilityId)}/controls/${encodeURIComponent(controlId)}`, input); }
  issueAuditPack(facilityId) { return this._request('POST', `/api/v1/facilities/${encodeURIComponent(facilityId)}/audit-pack`, {}); }
  toggleEmergencyFreeze(active, reason) { return this._request('POST', '/api/v1/emergency-freeze', { active, reason }); }
  verifyAuditChain() { return this._request('GET', '/api/v1/audit/verify'); }

  async verifyCertificateOffline(token, expectedPrefix) {
    const jwksRes = await this.getJwks();
    if (!jwksRes.ok) return { valid: false, error: 'Failed to fetch JWKS' };
    return verifyCertificate(token, jwksRes.data, { expectedPrefix });
  }
}

/**
 * Express / Connect / Node HTTP Release-Gate Middleware.
 * Blocks CI/CD or SCADA OTA deployment requests with HTTP 423 (Locked) or 451 (Unavailable For Legal Reasons / Freeze)
 * unless H2SecForge firmware-gate returns APPROVED.
 */
export function createReleaseGateMiddleware(client, { facilityId, extractPayload } = {}) {
  return async function h2secReleaseGate(req, res, next) {
    try {
      const payload = typeof extractPayload === 'function' ? extractPayload(req) : req.body || {};
      const fid = facilityId || payload.facilityId;
      if (!fid) {
        res.statusCode = 400;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: 'H2SecForge middleware requires facilityId' }));
        return;
      }
      const result = await client.evaluateFirmwareGate(fid, payload);
      if (result.status === 200 && result.data?.gate?.decision === 'APPROVED') {
        req.h2secGate = result.data;
        if (typeof next === 'function') next();
        return;
      }
      res.statusCode = result.status === 451 ? 451 : 423;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({
        blocked: true,
        decision: result.data?.gate?.decision || 'BLOCKED',
        blocks: result.data?.gate?.blocks || [result.data],
      }));
    } catch (err) {
      res.statusCode = 503;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: `H2SecForge gate unreachable: ${err.message}` }));
    }
  };
}

export {
  verifyCertificate,
  validateEicCode,
  validateHrsStationId,
  validateDoeH2HubOrFrsId,
  validateElectrolyzerAssetId,
  validateAtexCertificate,
  validateSaeJ2601Profile,
};
