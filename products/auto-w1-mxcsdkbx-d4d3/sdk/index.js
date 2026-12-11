import { verifyCertificate } from '../src/security.js';
import {
  classifyLngFacility,
  evaluateCryogenicTelemetry,
  evaluateFirmwareOtaGate,
  evaluateLngIncident,
  evaluateSafetyPlcGate,
  generateEicCode,
  generateValidImoNumber,
  validateEicCode,
  validateFercDocket,
  validateImoNumber,
  validateLngAssetId,
  validatePhmsaLngId,
  validateUscgFacilityId,
} from '../src/lng-engine.js';

/**
 * LNGSecForge Official JavaScript / TypeScript SDK
 * - Zero external dependencies (Node.js 18+ built-in fetch + native Ed25519 crypto)
 * - Offline JWKS Ed25519 certificate verification
 * - Express / Connect HTTP 423 (Blocked) / 451 (Emergency Freeze) Release-Gate Middleware
 */

export class LngSecForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:4132').replace(/\/$/, '');
    this.apiKey = options.apiKey || '';
  }

  async _request(method, route, body = undefined) {
    const headers = { 'Content-Type': 'application/json' };
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    const res = await fetch(`${this.baseUrl}${route}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data = null;
    try {
      data = JSON.parse(text);
    } catch {
      data = { raw: text };
    }
    return { status: res.status, ok: res.ok, data };
  }

  health() {
    return this._request('GET', '/api/v1/health');
  }

  getJwks() {
    return this._request('GET', '/.well-known/jwks.json');
  }

  listFacilities() {
    return this._request('GET', '/api/v1/facilities');
  }

  registerFacility(payload) {
    return this._request('POST', '/api/v1/facilities', payload);
  }

  evaluateSafetyPlcGate(payload) {
    return this._request('POST', '/api/v1/gates/safety-plc', payload);
  }

  evaluateFirmwareOtaGate(payload) {
    return this._request('POST', '/api/v1/gates/firmware-ota', payload);
  }

  toggleEmergencyFreeze(payload) {
    return this._request('POST', '/api/v1/emergency-freeze', payload);
  }

  evaluateCryogenicTelemetry(payload) {
    return this._request('POST', '/api/v1/telemetry/cryogenic', payload);
  }

  recordIncident(payload) {
    return this._request('POST', '/api/v1/incidents', payload);
  }

  getControls(facilityId) {
    return this._request('GET', `/api/v1/controls/${encodeURIComponent(facilityId)}`);
  }

  sealAuditPack(facilityId) {
    return this._request('POST', `/api/v1/audit-pack/${encodeURIComponent(facilityId)}`);
  }

  verifyCertificateRemote(token, expectedPrefix) {
    return this._request('POST', '/api/v1/certs/verify', { token, expectedPrefix });
  }

  static verifyCertificateOffline(token, jwks, options = {}) {
    return verifyCertificate(token, jwks, options);
  }
}

/**
 * Express / Connect Middleware enforcing LNGSecForge Cryogenic Release Gate:
 * - Returns HTTP 451 if Global Emergency Freeze Kill-Switch is active.
 * - Returns HTTP 423 if facility has unwaived safety blockers or Audit Regression Gate fails.
 * - Attaches `req.lngSecForgeGate` on pass and calls `next()`.
 */
export function createLngReleaseGateMiddleware(options = {}) {
  const client = options.client || new LngSecForgeClient(options);
  const resolveFacilityId =
    options.resolveFacilityId ||
    ((req) => req.headers?.['x-lng-facility-id'] || req.query?.facilityId || options.facilityId);

  return async function lngReleaseGateMiddleware(req, res, next) {
    try {
      const health = await client.health();
      if (!health.ok) {
        return res.status(503).json({
          error: 'LNGSecForge release gate unreachable',
          upstreamStatus: health.status,
        });
      }
      if (health.data?.globalEmergencyFreeze) {
        return res.status(451).json({
          error: 'LNGSecForge Global Emergency Freeze Kill-Switch ACTIVE — OT release blocked',
          httpStatus: 451,
        });
      }
      const facilityId = resolveFacilityId(req);
      if (!facilityId) {
        return res.status(400).json({ error: 'Missing LNG facilityId for release gate' });
      }
      const postureRes = await client.getControls(facilityId);
      if (!postureRes.ok) {
        return res.status(postureRes.status).json({
          error: postureRes.data?.error || 'Facility posture check failed',
        });
      }
      if (!postureRes.data?.auditRegressionGatePassed) {
        return res.status(423).json({
          error: 'LNGSecForge Cryogenic Safety Gate LOCKED — active critical/non-waivable blockers',
          httpStatus: 423,
          facilityId,
          blockers: postureRes.data.blockers,
        });
      }
      req.lngSecForgeGate = {
        facilityId,
        complianceScorePct: postureRes.data.scorePct,
        verifiedAt: new Date().toISOString(),
      };
      return next();
    } catch (err) {
      return res.status(503).json({ error: `LNGSecForge gate error: ${err.message}` });
    }
  };
}

export {
  verifyCertificate,
  classifyLngFacility,
  evaluateSafetyPlcGate,
  evaluateFirmwareOtaGate,
  evaluateCryogenicTelemetry,
  evaluateLngIncident,
  validatePhmsaLngId,
  validateFercDocket,
  validateUscgFacilityId,
  validateImoNumber,
  generateValidImoNumber,
  validateEicCode,
  generateEicCode,
  validateLngAssetId,
};
