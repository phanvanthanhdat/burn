import crypto from 'node:crypto';

function timingSafeHexEqual(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) {
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Offline Ed25519 certificate verification against a SubseaSecForge JWKS document.
 */
export function verifyCertificateOffline(token, jwks, expectedPrefix = null) {
  try {
    const parts = String(token || '').split('.');
    if (parts.length !== 4) {
      return { valid: false, reason: 'MALFORMED_TOKEN_SEGMENTS' };
    }
    const [prefix, headerB64, payloadB64, sigB64] = parts;
    if (expectedPrefix && prefix !== expectedPrefix) {
      return { valid: false, reason: `PREFIX_MISMATCH_EXPECTED_${expectedPrefix}` };
    }
    const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    if (header.alg !== 'EdDSA' || header.typ !== prefix) {
      return { valid: false, reason: 'INVALID_HEADER' };
    }
    const keys = Array.isArray(jwks) ? jwks : Array.isArray(jwks?.keys) ? jwks.keys : [];
    const jwk = keys.find((k) => k.kid === header.kid);
    if (!jwk) {
      return { valid: false, reason: 'UNKNOWN_KID' };
    }
    const pubKey = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
      format: 'jwk'
    });
    const signingInput = `${prefix}.${headerB64}.${payloadB64}`;
    const ok = crypto.verify(null, Buffer.from(signingInput, 'utf8'), pubKey, Buffer.from(sigB64, 'base64url'));
    if (!ok) {
      return { valid: false, reason: 'INVALID_SIGNATURE' };
    }
    if (typeof payload.exp === 'number' && Math.floor(Date.now() / 1000) > payload.exp) {
      return { valid: false, reason: 'TOKEN_EXPIRED', header, payload };
    }
    return { valid: true, prefix, header, payload };
  } catch (err) {
    return { valid: false, reason: `VERIFY_ERROR:${err.message}` };
  }
}

/**
 * Verify X-SubseaSecForge-Signature dual-HMAC header (`t=...,v1=...,v1_prev=...`).
 */
export function verifyWebhookSignature(signatureHeader, rawBody, secret, maxAgeSec = 300) {
  const parts = Object.fromEntries(
    String(signatureHeader || '')
      .split(',')
      .map((kv) => kv.trim().split('='))
      .filter(([k, v]) => k && v)
  );
  const ts = Number(parts.t);
  if (!Number.isFinite(ts) || (!parts.v1 && !parts.v1_prev)) {
    return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
  }
  const ageSec = Math.abs(Math.floor(Date.now() / 1000) - ts);
  if (maxAgeSec > 0 && ageSec > maxAgeSec) {
    return { valid: false, reason: 'SIGNATURE_TIMESTAMP_OUT_OF_WINDOW', age_sec: ageSec };
  }
  const expected = crypto.createHmac('sha256', String(secret)).update(`${parts.t}.${rawBody}`).digest('hex');
  if (parts.v1 && timingSafeHexEqual(parts.v1, expected)) {
    return { valid: true, matched_slot: 'v1', timestamp: ts };
  }
  if (parts.v1_prev && timingSafeHexEqual(parts.v1_prev, expected)) {
    return { valid: true, matched_slot: 'v1_prev', timestamp: ts };
  }
  return { valid: false, reason: 'HMAC_MISMATCH' };
}

export class SubseaSecForgeClient {
  constructor({ baseUrl, apiKey = null, fetchImpl = globalThis.fetch } = {}) {
    if (!baseUrl) {
      throw new Error('baseUrl is required');
    }
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey;
    this.fetchImpl = fetchImpl;
  }

  async request(method, path, { body, headers: extraHeaders = {}, raw = false, skipAuth = false } = {}) {
    const headers = { Accept: raw ? '*/*' : 'application/json', ...extraHeaders };
    if (!skipAuth && this.apiKey && !headers['X-API-Key'] && !headers.Authorization) {
      headers['X-API-Key'] = this.apiKey;
    }
    if (body !== undefined && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: body !== undefined ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined
    });
    const text = await res.text();
    if (raw) {
      if (!res.ok) {
        const err = new Error(`HTTP ${res.status}`);
        err.status = res.status;
        err.body = text;
        throw err;
      }
      return { status: res.status, headers: res.headers, text };
    }
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { raw: text };
    }
    if (!res.ok) {
      const err = new Error(parsed.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.body = parsed;
      throw err;
    }
    return parsed;
  }

  // Public & Discovery
  health() { return this.request('GET', '/api/health', { skipAuth: true }); }
  getJwks() { return this.request('GET', '/.well-known/jwks.json', { skipAuth: true }); }
  getOpenApi() { return this.request('GET', '/api/openapi.json', { skipAuth: true }); }
  getWidgetSummary() { return this.request('GET', '/api/widget/summary', { skipAuth: true }); }
  verifyCertificate(certificate, expectedPrefix = null) {
    return this.request('POST', '/api/verify', { body: { certificate, expected_prefix: expectedPrefix }, skipAuth: true });
  }
  viewPortal(token, pin = null) {
    const headers = { Authorization: `Bearer ${token}` };
    if (pin) headers['X-Portal-Pin'] = pin;
    return this.request('GET', '/api/portal/view', { headers, skipAuth: true });
  }

  // Dashboard & Validators
  getDashboard() { return this.request('GET', '/api/dashboard'); }
  getTotpStatus() { return this.request('GET', '/api/totp/status'); }
  validateIdentifiers(payload) { return this.request('POST', '/api/validators/check', { body: payload }); }

  // Cable Systems
  listCables() { return this.request('GET', '/api/cables'); }
  registerCable(payload) { return this.request('POST', '/api/cables', { body: payload }); }
  getCable(cableSystemId) { return this.request('GET', `/api/cables/${encodeURIComponent(cableSystemId)}`); }

  // 5-Gate Hard-Block & Firmware OTA + Emergency Freeze
  listGates() { return this.request('GET', '/api/gates'); }
  evaluateGate(payload) { return this.request('POST', '/api/gates/evaluate', { body: payload }); }
  listFirmware() { return this.request('GET', '/api/firmware'); }
  evaluateFirmware(payload) { return this.request('POST', '/api/firmware/evaluate', { body: payload }); }
  setEmergencyFreeze(payload) { return this.request('POST', '/api/emergency-freeze', { body: payload }); }

  // Telemetry & Maritime AIS Intrusion
  listTelemetry() { return this.request('GET', '/api/telemetry'); }
  ingestTelemetry(payload) { return this.request('POST', '/api/telemetry', { body: payload }); }
  listMaritimeIntrusions() { return this.request('GET', '/api/maritime/intrusions'); }
  evaluateMaritimeIntrusion(payload) { return this.request('POST', '/api/maritime/intrusions', { body: payload }); }

  // Incidents
  listIncidents() { return this.request('GET', '/api/incidents'); }
  declareIncident(payload) { return this.request('POST', '/api/incidents', { body: payload }); }
  acknowledgeIncident(incidentId, payload) {
    return this.request('POST', `/api/incidents/${encodeURIComponent(incidentId)}/acknowledge`, { body: payload });
  }

  // 18-Control Catalog, Posture & Waivers
  listControls() { return this.request('GET', '/api/controls'); }
  updateControl(controlId, payload) {
    return this.request('PATCH', `/api/controls/${encodeURIComponent(controlId)}`, { body: payload });
  }
  getCompliancePosture({ sign = false } = {}) {
    return this.request('GET', `/api/compliance/posture${sign ? '?sign=true' : ''}`);
  }
  listWaivers() { return this.request('GET', '/api/waivers'); }
  createWaiver(payload) { return this.request('POST', '/api/waivers', { body: payload }); }

  // Supply-Chain HRV Vendors
  listVendors() { return this.request('GET', '/api/vendors'); }
  screenVendor(payload) { return this.request('POST', '/api/vendors', { body: payload }); }

  // 15-Year AES-256-GCM AAD Evidence Vault
  listVault() { return this.request('GET', '/api/vault'); }
  storeVault(payload) { return this.request('POST', '/api/vault', { body: payload }); }
  retrieveVault(recordId) { return this.request('GET', `/api/vault/${encodeURIComponent(recordId)}`); }
  setVaultLegalHold(recordId, legalHold, actor = 'legal-counsel') {
    return this.request('PATCH', `/api/vault/${encodeURIComponent(recordId)}/legal-hold`, {
      body: { legal_hold: Boolean(legalHold), actor }
    });
  }
  rotateVaultKek(actor = 'security-admin') {
    return this.request('POST', '/api/vault/rotate-kek', { body: { actor } });
  }
  shredVault(recordId, payload) {
    return this.request('POST', `/api/vault/${encodeURIComponent(recordId)}/shred`, { body: payload });
  }
  auditVault() { return this.request('GET', '/api/vault/audit'); }

  // Certificates, Key Rotation & Portal Tokens
  listCertificates() { return this.request('GET', '/api/certificates'); }
  rotateSigningKey() { return this.request('POST', '/api/keys/rotate', { body: {} }); }
  mintPortalToken(payload) { return this.request('POST', '/api/portal/tokens', { body: payload }); }
  revokePortalToken(jti) { return this.request('POST', `/api/portal/tokens/${encodeURIComponent(jti)}/revoke`, { body: {} }); }

  // Webhooks
  listWebhooks() { return this.request('GET', '/api/webhooks'); }
  registerWebhook(payload) { return this.request('POST', '/api/webhooks', { body: payload }); }
  rotateWebhookSecret(webhookId) {
    return this.request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/rotate-secret`, { body: {} });
  }
  testWebhook(event = 'subsea.test') { return this.request('POST', '/api/webhooks/test', { body: { event } }); }
  listWebhookDeliveries() { return this.request('GET', '/api/webhooks/deliveries'); }

  // Exports & Tamper-Evident Audit Ledger
  exportDossierHtml(cableSystemId = null) {
    const qs = cableSystemId ? `?cable_system_id=${encodeURIComponent(cableSystemId)}` : '';
    return this.request('GET', `/api/exports/dossier.html${qs}`, { raw: true });
  }
  exportCsv(type = 'cables') {
    return this.request('GET', `/api/exports/csv?type=${encodeURIComponent(type)}`, { raw: true });
  }
  exportOfflineBundle() { return this.request('GET', '/api/exports/bundle.json'); }
  getAuditLedger() { return this.request('GET', '/api/audit-ledger'); }
  verifyAuditLedger() { return this.request('GET', '/api/audit-ledger/verify'); }

  static verifyCertificateOffline(token, jwks, expectedPrefix = null) {
    return verifyCertificateOffline(token, jwks, expectedPrefix);
  }

  static verifyWebhookSignature(signatureHeader, rawBody, secret, maxAgeSec = 300) {
    return verifyWebhookSignature(signatureHeader, rawBody, secret, maxAgeSec);
  }
}

export default SubseaSecForgeClient;
