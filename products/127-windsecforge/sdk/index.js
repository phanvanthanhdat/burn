'use strict';

const crypto = require('node:crypto');

class WindSecForgeClient {
  constructor({ baseUrl, apiKey }) {
    if (!baseUrl) throw new Error('baseUrl is required');
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey || null;
  }

  async request(method, path, body) {
    const headers = { Accept: 'application/json' };
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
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
      parsed = { raw: text };
    }
    if (!res.ok) {
      const err = new Error(parsed.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = parsed.code;
      err.body = parsed;
      throw err;
    }
    return parsed;
  }

  health() { return this.request('GET', '/api/health'); }
  getJwks() { return this.request('GET', '/.well-known/jwks.json'); }
  getOverview() { return this.request('GET', '/api/overview'); }
  validateEic(code) { return this.request('POST', '/api/validators/eic', { code }); }
  validateIec61400(id, eiaPlantCode) { return this.request('POST', '/api/validators/iec61400', { id, eiaPlantCode }); }
  listFarms() { return this.request('GET', '/api/farms'); }
  registerFarm(payload) { return this.request('POST', '/api/farms', payload); }
  certifyFarm(farmId, payload) { return this.request('POST', `/api/farms/${encodeURIComponent(farmId)}/certify`, payload); }
  listControls(farmId) { return this.request('GET', `/api/controls${farmId ? `?farmId=${encodeURIComponent(farmId)}` : ''}`); }
  updateControl(controlId, payload) { return this.request('PATCH', `/api/controls/${encodeURIComponent(controlId)}`, payload); }
  listNodes(farmId) { return this.request('GET', `/api/nodes${farmId ? `?farmId=${encodeURIComponent(farmId)}` : ''}`); }
  registerNode(payload) { return this.request('POST', '/api/nodes', payload); }
  approveNode(nodeId, payload) { return this.request('POST', `/api/nodes/${encodeURIComponent(nodeId)}/approve`, payload); }
  listAudits(farmId) { return this.request('GET', `/api/audits${farmId ? `?farmId=${encodeURIComponent(farmId)}` : ''}`); }
  recordAudit(payload) { return this.request('POST', '/api/audits', payload); }
  approveAudit(auditId, payload) { return this.request('POST', `/api/audits/${encodeURIComponent(auditId)}/approve`, payload); }
  listOta(farmId) { return this.request('GET', `/api/ota${farmId ? `?farmId=${encodeURIComponent(farmId)}` : ''}`); }
  stageOta(payload) { return this.request('POST', '/api/ota', payload); }
  approveOta(otaId, payload) { return this.request('POST', `/api/ota/${encodeURIComponent(otaId)}/approve`, payload); }
  deployOta(otaId) { return this.request('POST', `/api/ota/${encodeURIComponent(otaId)}/deploy`, {}); }
  abortOta(otaId, reason) { return this.request('POST', `/api/ota/${encodeURIComponent(otaId)}/abort`, { reason }); }
  listIncidents(farmId) { return this.request('GET', `/api/incidents${farmId ? `?farmId=${encodeURIComponent(farmId)}` : ''}`); }
  openIncident(payload) { return this.request('POST', '/api/incidents', payload); }
  updateIncident(incidentId, payload) { return this.request('PATCH', `/api/incidents/${encodeURIComponent(incidentId)}`, payload); }
  closeIncident(incidentId, payload) { return this.request('POST', `/api/incidents/${encodeURIComponent(incidentId)}/close`, payload); }
  listVendors(farmId) { return this.request('GET', `/api/vendors${farmId ? `?farmId=${encodeURIComponent(farmId)}` : ''}`); }
  registerVendor(payload) { return this.request('POST', '/api/vendors', payload); }
  approveVendor(vendorId, payload) { return this.request('POST', `/api/vendors/${encodeURIComponent(vendorId)}/approve`, payload); }
  requestWaiver(payload) { return this.request('POST', '/api/waivers', payload); }
  approveWaiver(waiverId, payload) { return this.request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/approve`, payload); }
  setOtaFreeze(active, reason) { return this.request('POST', '/api/governance/freeze', { active, reason }); }
  runRadar() { return this.request('POST', '/api/radar/run', {}); }
  storeVault(payload) { return this.request('POST', '/api/vault', payload); }
  decryptVault(id) { return this.request('POST', `/api/vault/${encodeURIComponent(id)}/decrypt`, {}); }
  verifyAuditChain() { return this.request('GET', '/api/audit/verify'); }

  static verifyCertificateOffline(token, expectedPrefix, jwks) {
    try {
      const parts = String(token || '').split('.');
      if (parts.length !== 4) return { valid: false, reason: 'MALFORMED_TOKEN' };
      const [prefix, hB64, pB64, sB64] = parts;
      if (expectedPrefix && prefix !== expectedPrefix) {
        return { valid: false, reason: `PREFIX_MISMATCH:${prefix}!=${expectedPrefix}` };
      }
      const header = JSON.parse(Buffer.from(hB64, 'base64url').toString('utf8'));
      const payload = JSON.parse(Buffer.from(pB64, 'base64url').toString('utf8'));
      const keys = Array.isArray(jwks) ? jwks : jwks && Array.isArray(jwks.keys) ? jwks.keys : [];
      const jwk = keys.find((k) => k.kid === header.kid);
      if (!jwk) return { valid: false, reason: `UNKNOWN_KID:${header.kid}` };
      const pubKey = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, format: 'jwk' });
      const ok = crypto.verify(null, Buffer.from(`${hB64}.${pB64}`, 'utf8'), pubKey, Buffer.from(sB64, 'base64url'));
      return ok ? { valid: true, prefix, header, payload } : { valid: false, reason: 'INVALID_SIGNATURE' };
    } catch (err) {
      return { valid: false, reason: err.message };
    }
  }
}

module.exports = { WindSecForgeClient };
