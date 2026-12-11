'use strict';

/**
 * SolarSecForge Zero-Dependency Node.js 18+ Client SDK & Express/Connect OT Release-Gate Middleware
 */
class SolarSecForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:4292', apiKey = '' } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey;
  }

  async request(method, path, body = undefined) {
    const headers = { 'Content-Type': 'application/json' };
    if (this.apiKey) headers['x-api-key'] = this.apiKey;
    const res = await fetch(`${this.baseUrl}${path}`, {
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
      const err = new Error((parsed && parsed.error && parsed.error.message) || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = parsed && parsed.error && parsed.error.code;
      err.body = parsed;
      throw err;
    }
    return parsed;
  }

  health() { return this.request('GET', '/health'); }
  getJwks() { return this.request('GET', '/.well-known/jwks.json'); }
  getOverview() { return this.request('GET', '/api/v1/overview'); }
  validateSolarIds(payload) { return this.request('POST', '/api/v1/validators/solar-ids', payload); }
  listPlants() { return this.request('GET', '/api/v1/plants'); }
  createPlant(payload) { return this.request('POST', '/api/v1/plants', payload); }
  getPlantReadiness(plantId) { return this.request('GET', `/api/v1/plants/${encodeURIComponent(plantId)}/readiness`); }
  runAuditRegression(plantId) { return this.request('POST', `/api/v1/plants/${encodeURIComponent(plantId)}/audit-regression`, {}); }
  certifyPlant(plantId, payload) { return this.request('POST', `/api/v1/plants/${encodeURIComponent(plantId)}/certify`, payload); }
  registerInverter(payload) { return this.request('POST', '/api/v1/inverters', payload); }
  evaluateInverter(inverterId, payload = {}) { return this.request('POST', `/api/v1/inverters/${encodeURIComponent(inverterId)}/evaluate`, payload); }
  submitFirmwareOta(payload) { return this.request('POST', '/api/v1/firmware/ota', payload); }
  approveFirmwareOta(packageId, payload) { return this.request('POST', `/api/v1/firmware/ota/${encodeURIComponent(packageId)}/approve`, payload); }
  setEmergencyGridFreeze(active, reason) { return this.request('POST', '/api/v1/governance/freeze', { active, reason }); }
  openIncident(payload) { return this.request('POST', '/api/v1/incidents', payload); }
  runRadarSweep() { return this.request('POST', '/api/v1/radar/sweep', {}); }
  verifyCertificate(token) { return this.request('POST', '/api/v1/certificates/verify', { token }); }
  verifyAuditChain() { return this.request('GET', '/api/v1/audit/verify'); }
  mintPortalToken(payload) { return this.request('POST', '/api/v1/portal/tokens', payload); }
  revokePortalToken(jti) { return this.request('POST', `/api/v1/portal/tokens/${encodeURIComponent(jti)}/revoke`, {}); }
}

/**
 * Express / Connect CI/CD & Grid-Control Release-Gate Middleware:
 * Blocks HTTP 451 / 423 when a plant fails SolarSecForge Audit Regression Gate or Emergency Grid Freeze is active.
 */
function createSolarReleaseGateMiddleware({ baseUrl, apiKey, plantId }) {
  const client = new SolarSecForgeClient({ baseUrl, apiKey });
  return async function solarSecForgeGate(req, res, next) {
    try {
      const targetPlant = plantId || (req.headers && req.headers['x-solar-plant-id']);
      const [overview, regression] = await Promise.all([
        client.getOverview(),
        client.runAuditRegression(targetPlant),
      ]);
      if (overview.governance && overview.governance.emergencyGridFreeze) {
        res.statusCode = 423;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: 'EMERGENCY_GRID_FREEZE_ACTIVE', governance: overview.governance }));
        return;
      }
      if (regression.gateStatus !== 'PASS') {
        res.statusCode = 451;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: 'SOLAR_COMPLIANCE_GATE_BLOCKED', regressions: regression.regressions }));
        return;
      }
      next();
    } catch (err) {
      next(err);
    }
  };
}

module.exports = {
  SolarSecForgeClient,
  createSolarReleaseGateMiddleware,
};
