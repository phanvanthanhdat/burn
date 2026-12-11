import { verifyCertificate } from '../src/security.js';

/**
 * HydroSecForge Zero-Dependency ESM SDK & Express/Connect Release-Gate Middleware
 */

export class HydroSecForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:4135', apiKey = '', actor = 'hydrosec-sdk' } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/$/, '');
    this.apiKey = apiKey;
    this.actor = actor;
  }

  async _req(method, endpoint, body = null, extraHeaders = {}) {
    const headers = {
      'x-api-key': this.apiKey,
      'x-actor': this.actor,
      ...extraHeaders,
    };
    const init = { method, headers };
    if (body !== null) {
      headers['content-type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(`${this.baseUrl}${endpoint}`, init);
    const contentType = res.headers.get('content-type') || '';
    const data = contentType.includes('application/json') ? await res.json() : await res.text();
    return { ok: res.ok, status: res.status, data, headers: res.headers };
  }

  health() {
    return this._req('GET', '/api/health');
  }

  getJwks() {
    return this._req('GET', '/.well-known/jwks.json');
  }

  validateIdentifiers(payload) {
    return this._req('POST', '/api/validators/check', payload);
  }

  listDams() {
    return this._req('GET', '/api/dams');
  }

  registerDam(payload) {
    return this._req('POST', '/api/dams', payload);
  }

  evaluateSafetyGate(damId, payload) {
    return this._req('POST', `/api/dams/${encodeURIComponent(damId)}/safety-gate`, payload);
  }

  evaluateTelemetry(damId, payload) {
    return this._req('POST', `/api/dams/${encodeURIComponent(damId)}/telemetry`, payload);
  }

  assessControl(damId, controlId, payload) {
    return this._req('PUT', `/api/dams/${encodeURIComponent(damId)}/controls/${encodeURIComponent(controlId)}`, payload);
  }

  requestWaiver(damId, payload) {
    return this._req('POST', `/api/dams/${encodeURIComponent(damId)}/waivers`, payload);
  }

  getPosture(damId) {
    return this._req('GET', `/api/dams/${encodeURIComponent(damId)}/posture`);
  }

  evaluateFirmwareRelease(payload) {
    return this._req('POST', '/api/firmware/releases', payload);
  }

  setEmergencyFreeze(active, reason = '') {
    return this._req('POST', '/api/emergency-freeze', { active, reason });
  }

  declareIncident(payload) {
    return this._req('POST', '/api/incidents', payload);
  }

  sealEvidence(payload) {
    return this._req('POST', '/api/vault/evidence', payload);
  }

  unsealEvidence(evidenceId) {
    return this._req('POST', `/api/vault/evidence/${encodeURIComponent(evidenceId)}/unseal`, {});
  }

  verifyAuditChain() {
    return this._req('GET', '/api/audit/verify');
  }

  async verifyCertificateOffline(token, options = {}) {
    const jwksRes = await this.getJwks();
    if (!jwksRes.ok) {
      return { valid: false, error: `Failed to fetch JWKS (${jwksRes.status})` };
    }
    return verifyCertificate(token, jwksRes.data, options);
  }
}

/**
 * Express / Connect CI/CD & Hydro SCADA Release-Gate Middleware
 * - Returns HTTP 451 (Unavailable For Legal Reasons) if Global Hydro OT Emergency Freeze is active.
 * - Returns HTTP 423 (Locked) if the target dam's compliance posture is blocked by a safety invariant
 *   failure or audit regression, or if minimum score threshold is not met.
 */
export function hydroReleaseGateMiddleware({
  client,
  damId,
  minScorePercent = 80,
} = {}) {
  if (!client) throw new Error('hydroReleaseGateMiddleware requires a HydroSecForgeClient instance');
  return async function hydroReleaseGate(req, res, next) {
    try {
      const targetDamId = typeof damId === 'function' ? damId(req) : damId || req.headers['x-dam-id'];
      const healthRes = await client.health();
      if (healthRes.ok && healthRes.data?.emergencyFreeze?.active) {
        res.statusCode = 451;
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            blocked: true,
            code: 'HYDRO_EMERGENCY_FREEZE',
            reason: healthRes.data.emergencyFreeze.reason,
          }),
        );
        return;
      }
      if (!targetDamId) {
        res.statusCode = 400;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ blocked: true, error: 'Missing damId for hydro release gate' }));
        return;
      }
      const postureRes = await client.getPosture(targetDamId);
      if (!postureRes.ok) {
        res.statusCode = 423;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ blocked: true, error: 'Unable to verify hydro dam posture' }));
        return;
      }
      const { posture } = postureRes.data;
      if (posture.auditRegressionGateBlocked || posture.scorePercent < minScorePercent) {
        res.statusCode = 423;
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            blocked: true,
            code: 'HYDRO_POSTURE_GATE_LOCKED',
            postureVerdict: posture.postureVerdict,
            scorePercent: posture.scorePercent,
            minScorePercent,
          }),
        );
        return;
      }
      req.hydroPosture = posture;
      next();
    } catch (err) {
      next(err);
    }
  };
}

export { verifyCertificate };
