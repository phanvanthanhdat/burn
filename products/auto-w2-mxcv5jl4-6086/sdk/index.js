import { verifyEd25519Certificate, CERT_PREFIXES } from '../src/security.js';
import {
  validateCta2063Serial,
  generateCta2063Serial,
  validateFaaRegistration,
  validateEasaOperatorId,
  generateEasaOperatorId,
  validateIcao24Hex,
  validateFccId,
  classifyFleetScope,
  evaluatePreFlightGate,
  evaluateFirmwareOta,
  verifyFirmwareDetachedSignature,
  analyzeTelemetryStream,
  calculateIncidentClocksAndExposure,
  evaluateMissionCorridor,
  DEFAULT_NFZ_ZONES,
} from '../src/dronesec-engine.js';

/**
 * DroneSecForge Official JavaScript / TypeScript SDK
 * - Zero external dependencies (Node.js 18+ built-in fetch + native Ed25519 crypto)
 * - Offline JWKS Ed25519 certificate verification with prefix & JTI revocation checks
 * - Express / Connect HTTP 423 (Hard-Blocked) / 451 (Global Freeze) Dispatch-Gate Middleware
 */

export class DroneSecForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:4186').replace(/\/$/, '');
    this.apiKey = options.apiKey || '';
    this.role = options.role || 'ADMIN';
  }

  async _request(method, route, body = undefined, extraHeaders = {}) {
    const headers = { 'Content-Type': 'application/json', ...extraHeaders };
    if (this.apiKey) headers['x-api-key'] = this.apiKey;
    if (this.role) headers['x-role'] = this.role;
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

  getOpenApi() {
    return this._request('GET', '/api/v1/openapi.json');
  }

  getBadge() {
    return this._request('GET', '/api/v1/badge');
  }

  getOverview() {
    return this._request('GET', '/api/v1/overview');
  }

  validateIdentifiers(payload) {
    return this._request('POST', '/api/v1/validators/check', payload);
  }

  classifySora(payload) {
    return this._request('POST', '/api/v1/sora/classify', payload);
  }

  listFleets() {
    return this._request('GET', '/api/v1/fleets');
  }

  registerFleet(payload) {
    return this._request('POST', '/api/v1/fleets', payload);
  }

  certifyFleet(fleetId) {
    return this._request('POST', `/api/v1/fleets/${encodeURIComponent(fleetId)}/certify`, {});
  }

  listMissions() {
    return this._request('GET', '/api/v1/missions');
  }

  authorizeMission(payload) {
    return this._request('POST', '/api/v1/missions/authorize', payload);
  }

  listGates() {
    return this._request('GET', '/api/v1/gates');
  }

  evaluatePreFlightGate(payload) {
    return this._request('POST', '/api/v1/gates/evaluate', payload);
  }

  listFirmware() {
    return this._request('GET', '/api/v1/firmware');
  }

  evaluateFirmwareOta(payload) {
    return this._request('POST', '/api/v1/firmware/evaluate', payload);
  }

  listTelemetry() {
    return this._request('GET', '/api/v1/telemetry');
  }

  analyzeTelemetry(payload) {
    return this._request('POST', '/api/v1/telemetry/analyze', payload);
  }

  listIncidents() {
    return this._request('GET', '/api/v1/incidents');
  }

  createIncident(payload) {
    return this._request('POST', '/api/v1/incidents', payload);
  }

  closeIncident(incidentId, payload = {}) {
    return this._request('POST', `/api/v1/incidents/${encodeURIComponent(incidentId)}/close`, payload);
  }

  listVendors() {
    return this._request('GET', '/api/v1/vendors');
  }

  registerVendor(payload) {
    return this._request('POST', '/api/v1/vendors', payload);
  }

  attestVendor(vendorId) {
    return this._request('POST', `/api/v1/vendors/${encodeURIComponent(vendorId)}/attest`, {});
  }

  listControls() {
    return this._request('GET', '/api/v1/controls');
  }

  updateControl(controlId, payload) {
    return this._request('PATCH', `/api/v1/controls/${encodeURIComponent(controlId)}`, payload);
  }

  listWaivers() {
    return this._request('GET', '/api/v1/waivers');
  }

  requestWaiver(payload) {
    return this._request('POST', '/api/v1/waivers', payload);
  }

  getGovernanceStatus() {
    return this._request('GET', '/api/v1/governance/status');
  }

  toggleGlobalFreeze(payload) {
    return this._request('POST', '/api/v1/governance/freeze', payload);
  }

  issueAuditPack(payload = {}) {
    return this._request('POST', '/api/v1/governance/audit-pack', payload);
  }

  listVault() {
    return this._request('GET', '/api/v1/vault');
  }

  storeVaultRecord(payload) {
    return this._request('POST', '/api/v1/vault', payload);
  }

  rotateVaultKek() {
    return this._request('POST', '/api/v1/vault/rotate-kek', {});
  }

  decryptVaultRecord(recordId) {
    return this._request('POST', `/api/v1/vault/${encodeURIComponent(recordId)}/decrypt`, {});
  }

  setVaultLegalHold(recordId, legalHold) {
    return this._request('POST', `/api/v1/vault/${encodeURIComponent(recordId)}/legal-hold`, { legalHold });
  }

  shredVaultRecord(recordId, payload = {}) {
    return this._request('DELETE', `/api/v1/vault/${encodeURIComponent(recordId)}`, payload);
  }

  listCertificates() {
    return this._request('GET', '/api/v1/certificates');
  }

  getCrl() {
    return this._request('GET', '/api/v1/certificates/crl');
  }

  revokeCertificate(jti, payload) {
    return this._request('POST', `/api/v1/certificates/${encodeURIComponent(jti)}/revoke`, payload);
  }

  verifyCertificateRemote(certificate) {
    return this._request('POST', '/api/v1/certificates/verify', { certificate });
  }

  rotateKeys() {
    return this._request('POST', '/api/v1/keys/rotate', {});
  }

  listPortalSessions() {
    return this._request('GET', '/api/v1/portal/sessions');
  }

  createPortalSession(payload) {
    return this._request('POST', '/api/v1/portal/sessions', payload);
  }

  revokePortalSession(portalId) {
    return this._request('POST', `/api/v1/portal/sessions/${encodeURIComponent(portalId)}/revoke`, {});
  }

  accessPortal(token, pin) {
    return this._request('POST', '/api/v1/portal/access', { token, pin });
  }

  listWebhooks() {
    return this._request('GET', '/api/v1/webhooks');
  }

  registerWebhook(payload) {
    return this._request('POST', '/api/v1/webhooks', payload);
  }

  rotateWebhookSecret(webhookId) {
    return this._request('POST', `/api/v1/webhooks/${encodeURIComponent(webhookId)}/rotate-secret`, {});
  }

  testWebhooks(eventType = 'test.ping') {
    return this._request('POST', '/api/v1/webhooks/test', { eventType });
  }

  verifyAuditChain() {
    return this._request('GET', '/api/v1/audit/verify');
  }

  exportCsv(dataset) {
    return this._request('GET', `/api/v1/exports/csv/${encodeURIComponent(dataset)}`);
  }

  getDossier(fleetId = null) {
    const qs = fleetId ? `?fleetId=${encodeURIComponent(fleetId)}` : '';
    return this._request('GET', `/api/v1/exports/dossier${qs}`);
  }

  static verifyCertificateOffline(certificate, keyRecordsOrJwks, options = {}) {
    const res = verifyEd25519Certificate(certificate, keyRecordsOrJwks);
    if (!res.valid) return res;
    if (options.expectedPrefix && res.prefix !== options.expectedPrefix) {
      return {
        valid: false,
        prefix: res.prefix,
        header: res.header,
        payload: res.payload,
        error: `Certificate prefix mismatch: expected ${options.expectedPrefix}, got ${res.prefix}`,
      };
    }
    if (Array.isArray(options.revokedJtis) && options.revokedJtis.includes(res.payload?.jti)) {
      return {
        valid: false,
        prefix: res.prefix,
        header: res.header,
        payload: res.payload,
        error: `Certificate JTI ${res.payload.jti} has been revoked`,
      };
    }
    return res;
  }
}

/**
 * Express / Connect Middleware enforcing DroneSecForge BVLOS Dispatch Gate:
 * - Returns HTTP 451 if Global Fleet Grounding / OTA Freeze Kill-Switch is active.
 * - Returns HTTP 423 if pre-flight gate evaluation fails or Audit Regression Gate blocks dispatch.
 * - Attaches `req.droneSecForgeGate` on pass and invokes `next()`.
 */
export function createDroneSecDispatchGateMiddleware(options = {}) {
  const client = options.client || new DroneSecForgeClient(options);
  const resolveFleetId =
    options.resolveFleetId ||
    ((req) => req.headers?.['x-uas-fleet-id'] || req.query?.fleetId || options.fleetId || 'fleet-us-grid-01');

  return async function droneSecDispatchGateMiddleware(req, res, next) {
    try {
      const govRes = await client.getGovernanceStatus();
      if (!govRes.ok) {
        return res.status(503).json({
          error: 'DroneSecForge dispatch gate unreachable',
          upstreamStatus: govRes.status,
        });
      }
      if (govRes.data?.globalFreezeActive) {
        return res.status(451).json({
          error: 'DroneSecForge Global Fleet Grounding Kill-Switch ACTIVE — BVLOS dispatch grounded',
          httpStatus: 451,
          freezeReason: govRes.data.freezeReason,
        });
      }
      const fleetId = resolveFleetId(req);
      const readiness = govRes.data?.readiness;
      if (!readiness?.readyForCertification) {
        return res.status(423).json({
          error: 'DroneSecForge Audit Regression Gate LOCKED — active compliance or safety blockers',
          httpStatus: 423,
          fleetId,
          blockers: readiness?.blockers || [],
        });
      }
      if (options.gatePayloadResolver) {
        const gatePayload = await options.gatePayloadResolver(req, fleetId);
        const gateRes = await client.evaluatePreFlightGate({ fleetId, ...gatePayload });
        if (!gateRes.ok) {
          return res.status(gateRes.status === 451 ? 451 : 423).json({
            error: 'DroneSecForge 5-Hard-Block Pre-Flight Gate grounded dispatch',
            httpStatus: gateRes.status,
            fleetId,
            evaluation: gateRes.data?.evaluation || gateRes.data,
          });
        }
        req.droneSecForgeGate = {
          fleetId,
          complianceScorePct: readiness.complianceScorePct,
          evaluationId: gateRes.data?.evaluation?.id,
          certificateJti: gateRes.data?.certificate?.jti,
          verifiedAt: new Date().toISOString(),
        };
      } else {
        req.droneSecForgeGate = {
          fleetId,
          complianceScorePct: readiness.complianceScorePct,
          verifiedAt: new Date().toISOString(),
        };
      }
      return next();
    } catch (err) {
      return res.status(503).json({ error: `DroneSecForge gate error: ${err.message}` });
    }
  };
}

export {
  verifyEd25519Certificate,
  CERT_PREFIXES,
  validateCta2063Serial,
  generateCta2063Serial,
  validateFaaRegistration,
  validateEasaOperatorId,
  generateEasaOperatorId,
  validateIcao24Hex,
  validateFccId,
  classifyFleetScope,
  evaluatePreFlightGate,
  evaluateFirmwareOta,
  verifyFirmwareDetachedSignature,
  analyzeTelemetryStream,
  calculateIncidentClocksAndExposure,
  evaluateMissionCorridor,
  DEFAULT_NFZ_ZONES,
};
