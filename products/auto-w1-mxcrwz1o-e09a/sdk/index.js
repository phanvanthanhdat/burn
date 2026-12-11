import crypto from 'node:crypto';
import { verifyCertificate } from '../src/security.js';

/**
 * CCUSSecForge Zero-Dependency JavaScript/TypeScript SDK + Express/Connect 423/451 Release-Gate Middleware
 */

export class CCUSSecForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:4136', apiKey = '' } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey;
  }

  async _request(method, endpoint, body = undefined, extraHeaders = {}) {
    const headers = {
      'content-type': 'application/json',
      ...extraHeaders,
    };
    if (this.apiKey) headers['x-api-key'] = this.apiKey;
    const res = await fetch(`${this.baseUrl}${endpoint}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = { raw: text };
    }
    return { ok: res.ok, status: res.status, data: json, headers: res.headers };
  }

  health() {
    return this._request('GET', '/health');
  }

  getJwks() {
    return this._request('GET', '/.well-known/jwks.json');
  }

  getDashboard() {
    return this._request('GET', '/api/v1/dashboard');
  }

  validateIdentifiers(payload) {
    return this._request('POST', '/api/v1/validators/check', payload);
  }

  listFacilities() {
    return this._request('GET', '/api/v1/facilities');
  }

  registerFacility(payload) {
    return this._request('POST', '/api/v1/facilities', payload);
  }

  evaluateSafetyGate(payload) {
    return this._request('POST', '/api/v1/safety-gate/evaluate', payload);
  }

  evaluateFirmwareOta(payload, totpCode) {
    return this._request('POST', '/api/v1/firmware/evaluate', { ...payload, totpCode });
  }

  setEmergencyFreeze(active, reason, totpCode) {
    return this._request('POST', '/api/v1/emergency-freeze', { active, reason, totpCode });
  }

  evaluateMrvBatch(payload) {
    return this._request('POST', '/api/v1/mrv/evaluate', payload);
  }

  logIncident(payload) {
    return this._request('POST', '/api/v1/incidents', payload);
  }

  getPosture(facilityId) {
    return this._request('GET', `/api/v1/controls/${encodeURIComponent(facilityId)}`);
  }

  issueAttestation(facilityId) {
    return this._request('POST', `/api/v1/attestations/${encodeURIComponent(facilityId)}`);
  }

  verifyAuditChain() {
    return this._request('GET', '/api/v1/audit/verify');
  }

  /**
   * Offline Ed25519 Certificate verification using fetched JWKS without contacting server.
   */
  verifyCertificateOffline(token, jwks, options = {}) {
    return verifyCertificate(token, jwks, options);
  }

  /**
   * Verify dual-secret HMAC-SHA256 webhook signature header (`t=...,v1=...,v1_prev=...`).
   */
  verifyWebhookSignature(rawBody, signatureHeader, secret, maxSkewSec = 300) {
    if (!signatureHeader || !secret) return false;
    const parts = Object.fromEntries(
      String(signatureHeader)
        .split(',')
        .map((kv) => kv.split('='))
        .filter(([k, v]) => k && v),
    );
    const ts = Number(parts.t);
    if (!ts || Math.abs(Math.floor(Date.now() / 1000) - ts) > maxSkewSec) return false;
    const expected = crypto.createHmac('sha256', secret).update(`${ts}.${rawBody}`).digest('hex');
    const candidates = [parts.v1, parts.v1_prev].filter(Boolean);
    return candidates.some((cand) => {
      const ba = Buffer.from(cand, 'utf8');
      const bb = Buffer.from(expected, 'utf8');
      return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
    });
  }
}

/**
 * Express / Connect 423 / 451 CCUS Injection & OTA Release-Gate Middleware.
 * Blocks downstream SCADA/CI-CD routes with HTTP 451 when Emergency Freeze is active
 * or HTTP 423 when facility readiness posture has an active Audit Regression Block.
 */
export function createCcusReleaseGateMiddleware({ client, facilityId }) {
  return async function ccusReleaseGateMiddleware(req, res, next) {
    try {
      const healthRes = await client.health();
      if (healthRes.ok && healthRes.data?.emergencyFreezeActive) {
        res.statusCode = 451;
        res.setHeader('content-type', 'application/json; charset=utf-8');
        res.end(
          JSON.stringify({
            error: 'CCUS Emergency Freeze Kill-Switch ACTIVE — injection/OTA deployment halted',
            code: 'CCUS_EMERGENCY_FREEZE_451',
          }),
        );
        return;
      }
      const targetFac = facilityId || req.headers['x-ccus-facility-id'];
      if (targetFac) {
        const postureRes = await client.getPosture(targetFac);
        if (!postureRes.ok || postureRes.data?.auditRegressionBlocked) {
          res.statusCode = 423;
          res.setHeader('content-type', 'application/json; charset=utf-8');
          res.end(
            JSON.stringify({
              error: 'CCUS Safety/Compliance Gate LOCKED — audit regression or non-waivable invariant failure',
              code: 'CCUS_SAFETY_GATE_LOCKED_423',
              posture: postureRes.data || null,
            }),
          );
          return;
        }
      }
      next();
    } catch (err) {
      res.statusCode = 503;
      res.setHeader('content-type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: `CCUSSecForge gate unavailable: ${err.message}` }));
    }
  };
}
