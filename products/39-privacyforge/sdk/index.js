'use strict';

const crypto = require('node:crypto');

function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function verifyCertificateOffline(certString, jwks, expectedTyp = null) {
  if (!certString || typeof certString !== 'string') {
    return { valid: false, error: 'Missing certificate string' };
  }
  const parts = certString.split('.');
  if (parts.length !== 3) {
    return { valid: false, error: 'Malformed certificate' };
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, error: 'Invalid base64url JSON' };
  }
  if (!header || header.alg !== 'EdDSA') {
    return { valid: false, error: 'Unsupported algorithm' };
  }
  if (expectedTyp && header.typ !== expectedTyp) {
    return { valid: false, error: `Expected typ=${expectedTyp}, got ${header.typ}` };
  }
  const keys = Array.isArray(jwks) ? jwks : (jwks && Array.isArray(jwks.keys) ? jwks.keys : []);
  const matched = keys.find((k) => k.kid === header.kid);
  if (!matched) {
    return { valid: false, error: `Unknown kid: ${header.kid}` };
  }
  const publicKeyObj = matched.publicPem
    ? crypto.createPublicKey(matched.publicPem)
    : crypto.createPublicKey({
      key: { kty: matched.kty || 'OKP', crv: matched.crv || 'Ed25519', x: matched.x },
      format: 'jwk'
    });
  const ok = crypto.verify(
    null,
    Buffer.from(`${headerB64}.${payloadB64}`, 'utf8'),
    publicKeyObj,
    Buffer.from(sigB64, 'base64url')
  );
  if (!ok) {
    return { valid: false, error: 'Signature verification failed' };
  }
  return { valid: true, header, payload, kid: header.kid, typ: header.typ };
}

function verifyWebhookSignature(rawBody, headers, secret, toleranceSec = 300) {
  const norm = {};
  for (const [k, v] of Object.entries(headers || {})) {
    norm[String(k).toLowerCase()] = String(v);
  }
  const ts = norm['x-privacyforge-timestamp'];
  const sig = norm['x-privacyforge-signature'];
  const sigNext = norm['x-privacyforge-signature-next'];
  if (!ts || !sig) return { valid: false, reason: 'MISSING_SIGNATURE_HEADERS' };
  const tsNum = Number(ts);
  if (!Number.isFinite(tsNum)) return { valid: false, reason: 'INVALID_TIMESTAMP' };
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - tsNum) > toleranceSec) return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody ?? '');
  const expected = `v1=${crypto.createHmac('sha256', secret).update(`${ts}.${bodyStr}`).digest('hex')}`;
  if (timingSafeEqualStr(sig, expected)) return { valid: true, matched: 'primary' };
  if (sigNext && timingSafeEqualStr(sigNext, expected)) return { valid: true, matched: 'secondary' };
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

class PrivacyForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3939').replace(/\/+$/, '');
    this.apiKey = options.apiKey || '';
    this.timeoutMs = Number(options.timeoutMs) || 8000;
  }

  async _request(method, route, body = null, expectText = false) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    const headers = {};
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    if (body !== null && body !== undefined) headers['Content-Type'] = 'application/json';
    try {
      const res = await fetch(`${this.baseUrl}${route}`, {
        method,
        headers,
        body: body !== null && body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal
      });
      // Preserve exact UTF-8 BOM bytes for CSV exports
      const rawBuf = Buffer.from(await res.arrayBuffer());
      const text = rawBuf.toString('utf8');
      if (!res.ok) {
        let parsed = null;
        try { parsed = JSON.parse(text); } catch { /* ignore */ }
        const err = new Error((parsed && (parsed.message || parsed.error)) || `HTTP ${res.status}`);
        err.statusCode = res.status;
        err.code = parsed && parsed.error ? parsed.error : `HTTP_${res.status}`;
        err.body = parsed || text;
        throw err;
      }
      if (expectText) return text;
      return text ? JSON.parse(text) : {};
    } finally {
      clearTimeout(timer);
    }
  }

  health() { return this._request('GET', '/health'); }
  getJwks() { return this._request('GET', '/.well-known/privacyforge-keys.json'); }
  getOverview() { return this._request('GET', '/api/overview'); }
  getPosture() { return this._request('GET', '/api/compliance/posture'); }
  runSweep(force = false) { return this._request('POST', '/api/compliance/sweep', { force }); }
  issueReadinessCertificate() { return this._request('POST', '/api/compliance/readiness-certificate', {}); }

  listRopa(params = {}) {
    const qs = new URLSearchParams(params).toString();
    return this._request('GET', `/api/ropa${qs ? `?${qs}` : ''}`);
  }
  createRopa(payload) { return this._request('POST', '/api/ropa', payload); }
  updateRopa(id, payload) { return this._request('PATCH', `/api/ropa/${encodeURIComponent(id)}`, payload); }
  checkLaunchGate(id) { return this._request('GET', `/api/ropa/${encodeURIComponent(id)}/launch-gate`); }

  listDpias() { return this._request('GET', '/api/dpias'); }
  createDpia(payload) { return this._request('POST', '/api/dpias', payload); }
  updateDpia(id, payload) { return this._request('PATCH', `/api/dpias/${encodeURIComponent(id)}`, payload); }
  decideDpia(id, payload) { return this._request('POST', `/api/dpias/${encodeURIComponent(id)}/decision`, payload); }

  listTransfers() { return this._request('GET', '/api/transfers'); }
  createTransfer(payload) { return this._request('POST', '/api/transfers', payload); }
  approveTransfer(id, payload) { return this._request('POST', `/api/transfers/${encodeURIComponent(id)}/approve`, payload); }

  listSchedules() { return this._request('GET', '/api/retention/schedules'); }
  createSchedule(payload) { return this._request('POST', '/api/retention/schedules', payload); }
  executePurge(scheduleId, payload) { return this._request('POST', `/api/retention/schedules/${encodeURIComponent(scheduleId)}/purge`, payload); }
  certifyPurge(purgeId, payload) { return this._request('POST', `/api/retention/purges/${encodeURIComponent(purgeId)}/certify`, payload); }
  placeLegalHold(payload) { return this._request('POST', '/api/retention/legal-holds', payload); }
  releaseLegalHold(holdId, payload = {}) { return this._request('POST', `/api/retention/legal-holds/${encodeURIComponent(holdId)}/release`, payload); }

  storeEvidence(payload) { return this._request('POST', '/api/vault/evidence', payload); }
  decryptEvidence(docId) { return this._request('POST', `/api/vault/evidence/${encodeURIComponent(docId)}/decrypt`, {}); }

  createPortalLink(payload) { return this._request('POST', '/api/portal-links', payload); }
  revokePortalLink(jti) { return this._request('POST', `/api/portal-links/${encodeURIComponent(jti)}/revoke`, {}); }

  exportCsv(dataset = 'ropa') { return this._request('GET', `/api/exports/csv?dataset=${encodeURIComponent(dataset)}`, null, true); }
  exportRegulatorPackHtml() { return this._request('GET', '/api/exports/regulator-pack.html', null, true); }
  exportForensicBundle() { return this._request('GET', '/api/exports/forensic.json'); }
  verifyAuditChain() { return this._request('GET', '/api/audit/verify'); }
}

function requireActivityPrivacyGate(client, activityIdOrResolver) {
  return async function privacyGateMiddleware(req, res, next) {
    try {
      const activityId = typeof activityIdOrResolver === 'function'
        ? activityIdOrResolver(req)
        : activityIdOrResolver;
      const gate = await client.checkLaunchGate(activityId);
      req.privacyGate = gate;
      if (!gate.allowed) {
        res.statusCode = 451;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(JSON.stringify({
          error: 'PRIVACY_GATE_BLOCKED',
          activityId: gate.activityId,
          blockers: gate.blockers
        }));
        return;
      }
      if (typeof next === 'function') next();
    } catch (err) {
      if (typeof next === 'function') next(err);
      else {
        res.statusCode = 502;
        res.end(JSON.stringify({ error: 'PRIVACY_GATE_UNREACHABLE', message: err.message }));
      }
    }
  };
}

function privacyForgeWebhookMiddleware(secret, options = {}) {
  const toleranceSec = Number(options.toleranceSec || 300);
  return function verifyWebhook(req, res, next) {
    const rawBody = req.rawBody !== undefined ? req.rawBody : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const check = verifyWebhookSignature(rawBody, req.headers || {}, secret, toleranceSec);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: 'INVALID_WEBHOOK_SIGNATURE', reason: check.reason }));
      return;
    }
    req.privacyForgeWebhook = check;
    if (typeof next === 'function') next();
  };
}

module.exports = {
  PrivacyForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  requireActivityPrivacyGate,
  privacyForgeWebhookMiddleware
};
