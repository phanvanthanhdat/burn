import { verifyCertificate } from '../src/security.js';
import {
  classifyOffshoreFacility,
  evaluateBopSafetyGate,
  evaluateFirmwareOtaGate,
  evaluateOffshoreIncident,
  evaluateOffshoreTelemetry,
  generateValidImoNumber,
  validateApiWellNumber,
  validateBseeComplexId,
  validateImoNumber,
  validateNordicUkFieldId,
  validateOffshoreAssetId,
} from '../src/rig-engine.js';

/**
 * RigSecForge Official JavaScript / TypeScript SDK
 * - Zero external dependencies (Node.js 18+ built-in fetch + native Ed25519 crypto)
 * - Offline JWKS Ed25519 certificate verification
 * - Express / Connect HTTP 423 (Blocked) / 451 (Emergency Freeze) Release-Gate Middleware
 */

export class RigSecForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:4134').replace(/\/$/, '');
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

  evaluateBopSafetyGate(payload) {
    return this._request('POST', '/api/v1/gates/safety-plc', payload);
  }

  evaluateFirmwareOtaGate(payload) {
    return this._request('POST', '/api/v1/gates/firmware-ota', payload);
  }

  toggleEmergencyFreeze(payload) {
    return this._request('POST', '/api/v1/emergency-freeze', payload);
  }

  evaluateOffshoreTelemetry(payload) {
    return this._request('POST', '/api/v1/telemetry/offshore', payload);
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
 * Express / Connect Middleware enforcing RigSecForge Offshore Release Gate:
 * - Returns HTTP 451 if Global Emergency Freeze Kill-Switch is active.
 * - Returns HTTP 423 if facility has unwaived safety blockers or Audit Regression Gate fails.
 * - Attaches `req.rigSecForgeGate` on pass and calls `next()`.
 */
export function createRigReleaseGateMiddleware(options = {}) {
  const client = options.client || new RigSecForgeClient(options);
  const resolveFacilityId =
    options.resolveFacilityId ||
    ((req) => req.headers?.['x-rig-facility-id'] || req.query?.facilityId || options.facilityId);

  return async function rigReleaseGateMiddleware(req, res, next) {
    try {
      const health = await client.health();
      if (!health.ok) {
        return res.status(503).json({
          error: 'RigSecForge release gate unreachable',
          upstreamStatus: health.status,
        });
      }
      if (health.data?.emergencyFreeze) {
        return res.status(451).json({
          error: 'Offshore OT Emergency Freeze Kill-Switch active',
          reason: health.data.freezeReason || 'Emergency OT freeze',
        });
      }

      const facilityId = resolveFacilityId(req);
      if (!facilityId) {
        return res.status(400).json({ error: 'facilityId is required for RigSecForge release gate' });
      }

      const controls = await client.getControls(facilityId);
      if (!controls.ok) {
        return res.status(controls.status === 404 ? 404 : 502).json({
          error: 'Failed to verify offshore unit compliance posture',
          details: controls.data,
        });
      }

      if (!controls.data?.posture?.auditRegressionGatePassed) {
        return res.status(423).json({
          error: 'RigSecForge Audit Regression Gate failed — BOP/SEMS blockers active',
          facilityId,
          failCount: controls.data?.posture?.failCount,
          nonWaivableFailCount: controls.data?.posture?.nonWaivableFailCount,
        });
      }

      req.rigSecForgeGate = {
        facilityId,
        scorePct: controls.data.posture.scorePct,
        verifiedAt: new Date().toISOString(),
      };
      return next();
    } catch (err) {
      return res.status(502).json({ error: `RigSecForge gate error: ${err.message}` });
    }
  };
}

export {
  classifyOffshoreFacility,
  evaluateBopSafetyGate,
  evaluateFirmwareOtaGate,
  evaluateOffshoreIncident,
  evaluateOffshoreTelemetry,
  generateValidImoNumber,
  validateApiWellNumber,
  validateBseeComplexId,
  validateImoNumber,
  validateNordicUkFieldId,
  validateOffshoreAssetId,
};
