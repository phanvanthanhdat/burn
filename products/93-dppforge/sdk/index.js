'use strict';

const crypto = require('node:crypto');

function verifyCertificateWithJwks(token, jwks, expectedPrefix = null) {
  if (typeof token !== 'string') return { valid: false, reason: 'INVALID_TOKEN_FORMAT' };
  const parts = token.trim().split('.');
  if (parts.length !== 4) return { valid: false, reason: 'INVALID_TOKEN_SEGMENTS' };
  const [prefix, h64, p64, s64] = parts;
  if (expectedPrefix && prefix !== expectedPrefix) {
    return { valid: false, reason: 'PREFIX_MISMATCH', expectedPrefix, actualPrefix: prefix };
  }
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(h64, 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(p64, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, reason: 'MALFORMED_JSON' };
  }
  const key = (jwks?.keys || []).find((k) => k.kid === header.kid);
  if (!key) return { valid: false, reason: 'UNKNOWN_KID', kid: header.kid };
  try {
    const pubKey = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: key.x },
      format: 'jwk',
    });
    const ok = crypto.verify(
      null,
      Buffer.from(`${prefix}.${h64}.${p64}`, 'utf8'),
      pubKey,
      Buffer.from(s64, 'base64url')
    );
    if (!ok) return { valid: false, reason: 'INVALID_SIGNATURE', kid: header.kid };
    return { valid: true, prefix, kid: header.kid, header, payload };
  } catch {
    return { valid: false, reason: 'VERIFICATION_ERROR', kid: header.kid };
  }
}

function verifyRepairabilityCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'DPPR1');
}

function verifyPassportCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'DPPP1');
}

function verifyUnsoldDisclosureCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'DPUD1');
}

function verifyWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'DPWA1');
}

function verifyRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'DPPS1');
}

function verifyWebhookSignature(rawBody, timestamp, sigHeader, secrets, maxAgeSeconds = 300) {
  const secretList = (Array.isArray(secrets) ? secrets : [secrets]).filter(Boolean);
  if (!rawBody || !timestamp || !sigHeader || secretList.length === 0) {
    return { valid: false, reason: 'MISSING_SIGNATURE_INPUT' };
  }
  const tsNum = Number(timestamp);
  if (!Number.isFinite(tsNum)) {
    return { valid: false, reason: 'INVALID_TIMESTAMP' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - tsNum) > maxAgeSeconds) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_WINDOW' };
  }
  const receivedSigs = String(sigHeader)
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.startsWith('v1='))
    .map((s) => s.slice(3));

  for (const sec of secretList) {
    const expected = crypto.createHmac('sha256', sec).update(`${timestamp}.${rawBody}`).digest();
    for (const hex of receivedSigs) {
      const actual = Buffer.from(hex, 'hex');
      if (actual.length === expected.length && crypto.timingSafeEqual(actual, expected)) {
        return { valid: true };
      }
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

class DPPForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3093').replace(/\/$/, '');
    this.role = options.role || 'ADMIN';
    this.actorId = options.actorId || `sdk_${this.role.toLowerCase()}`;
    this.actorEmail = options.actorEmail || `${this.role.toLowerCase()}@dppforge.eu`;
    this.memberStateScope = options.memberStateScope || null;
  }

  async request(method, route, body = undefined, extraHeaders = {}) {
    const headers = {
      'X-Role': this.role,
      'X-Actor-Id': this.actorId,
      'X-Actor-Email': this.actorEmail,
      ...extraHeaders,
    };
    if (this.memberStateScope) {
      headers['X-Member-State-Scope'] = this.memberStateScope;
    }
    const opts = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(`${this.baseUrl}${route}`, opts);
    const contentType = res.headers.get('content-type') || '';
    const data = contentType.includes('json') ? await res.json() : await res.text();
    if (!res.ok) {
      const err = new Error(typeof data === 'object' ? data.error || `HTTP ${res.status}` : String(data));
      err.status = res.status;
      err.code = typeof data === 'object' ? data.code : 'HTTP_ERROR';
      err.body = data;
      throw err;
    }
    return data;
  }

  health() {
    return this.request('GET', '/health');
  }

  getJwks() {
    return this.request('GET', '/.well-known/jwks.json');
  }

  getOverview(year = 2026) {
    return this.request('GET', `/api/overview?year=${encodeURIComponent(year)}`);
  }

  validateEori(eori) {
    return this.request('POST', '/api/validate-eori', { eori });
  }

  validateGtin14(gtin14) {
    return this.request('POST', '/api/validate-gtin', { gtin14 });
  }

  calculateRepairability(payload) {
    return this.request('POST', '/api/calculate-repairability', payload);
  }

  registerOperator(payload) {
    return this.request('POST', '/api/operators', payload);
  }

  registerProduct(payload) {
    return this.request('POST', '/api/products', payload);
  }

  submitAssessment(payload) {
    return this.request('POST', '/api/assessments', payload);
  }

  verifyAssessment(assessmentId, payload = {}) {
    return this.request('POST', `/api/assessments/${encodeURIComponent(assessmentId)}/verify`, payload);
  }

  draftPassport(payload) {
    return this.request('POST', '/api/passports', payload);
  }

  sealPassport(passportId) {
    return this.request('POST', `/api/passports/${encodeURIComponent(passportId)}/seal`, {});
  }

  getPassportJsonLd(passportId, tier = 'PUBLIC') {
    return this.request('GET', `/api/passports/${encodeURIComponent(passportId)}/jsonld?tier=${encodeURIComponent(tier)}`);
  }

  recordRepairEvent(passportId, payload) {
    return this.request('POST', `/api/passports/${encodeURIComponent(passportId)}/repairs`, payload);
  }

  recordUnsoldGoodsEvent(payload) {
    return this.request('POST', '/api/unsold', payload);
  }

  approveUnsoldDerogation(eventId) {
    return this.request('POST', `/api/unsold/${encodeURIComponent(eventId)}/approve`, {});
  }

  draftUnsoldDisclosure(payload) {
    return this.request('POST', '/api/disclosures', payload);
  }

  certifyUnsoldDisclosure(disclosureId) {
    return this.request('POST', `/api/disclosures/${encodeURIComponent(disclosureId)}/certify`, {});
  }

  evaluateMarketGate(params = {}) {
    const qs = new URLSearchParams();
    if (params.passportId) qs.set('passportId', params.passportId);
    if (params.euRegistryUri) qs.set('euRegistryUri', params.euRegistryUri);
    if (params.gtin14) qs.set('gtin14', params.gtin14);
    if (params.productId) qs.set('productId', params.productId);
    if (params.operatorId) qs.set('operatorId', params.operatorId);
    if (params.eori) qs.set('eori', params.eori);
    if (params.year || params.reportingYear) qs.set('year', String(params.year || params.reportingYear));
    return this.request('GET', `/api/market-gate?${qs.toString()}`);
  }

  runPostureRadar(payload = {}) {
    return this.request('POST', '/api/radar/run', payload);
  }

  requestWaiver(payload) {
    return this.request('POST', '/api/waivers', payload);
  }

  approveWaiver(waiverId) {
    return this.request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/approve`, {});
  }

  toggleFreeze(payload) {
    return this.request('POST', '/api/governance/freeze', payload);
  }

  storeVaultDocument(payload) {
    return this.request('POST', '/api/vault', payload);
  }

  decryptVaultDocument(docId) {
    return this.request('GET', `/api/vault/${encodeURIComponent(docId)}/decrypt`);
  }

  verifyAudit() {
    return this.request('GET', '/api/audit');
  }
}

function requireEsprMarketCleared(options = {}) {
  const client = options.client || new DPPForgeClient({ baseUrl: options.baseUrl });
  const resolveQuery =
    options.resolveQuery ||
    ((req) => ({
      passportId: req.headers?.['x-dpp-id'] || req.query?.passportId || req.body?.passportId,
      gtin14: req.headers?.['x-gtin14'] || req.query?.gtin14 || req.body?.gtin14,
      eori: req.headers?.['x-eori'] || req.query?.eori || req.body?.eori,
      year: req.query?.year || req.body?.reportingYear || 2026,
    }));

  return async function esprMarketGateMiddleware(req, res, next) {
    try {
      const q = resolveQuery(req);
      const { gate } = await client.evaluateMarketGate(q);
      if (gate.decision !== 'PASS') {
        res.status(451).json({
          error: 'EU ESPR (2024/1781) Market Placement & Customs Gate Blocked',
          code: 'ESPR_MARKET_BLOCKED',
          gate,
        });
        return;
      }
      req.esprGate = gate;
      next();
    } catch (err) {
      res.status(503).json({
        error: `DPPForge gate unreachable: ${err.message}`,
        code: 'ESPR_GATE_ERROR',
      });
    }
  };
}

function dppForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxAgeSeconds = options.maxAgeSeconds || 300;
  return function verifyDppWebhook(req, res, next) {
    const rawBody =
      typeof req.rawBody === 'string'
        ? req.rawBody
        : Buffer.isBuffer(req.rawBody)
          ? req.rawBody.toString('utf8')
          : typeof req.body === 'string'
            ? req.body
            : JSON.stringify(req.body || {});
    const ts = req.headers?.['x-dppforge-timestamp'];
    const sig = req.headers?.['x-dppforge-signature'];
    const check = verifyWebhookSignature(rawBody, ts, sig, secrets, maxAgeSeconds);
    if (!check.valid) {
      res.status(401).json({
        error: `Invalid DPPForge webhook signature: ${check.reason}`,
        code: 'WEBHOOK_SIGNATURE_INVALID',
      });
      return;
    }
    next();
  };
}

module.exports = {
  DPPForgeClient,
  verifyCertificateWithJwks,
  verifyRepairabilityCertificate,
  verifyPassportCertificate,
  verifyUnsoldDisclosureCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  requireEsprMarketCleared,
  dppForgeWebhookMiddleware,
};
