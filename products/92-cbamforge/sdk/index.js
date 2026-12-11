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

function verifyEmissionsCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'CBEM1');
}

function verifyDeclarationCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'CBDC1');
}

function verifySurrenderCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'CBSR1');
}

function verifyWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'CBWA1');
}

function verifyRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'CBPS1');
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

class CBAMForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3092').replace(/\/$/, '');
    this.role = options.role || 'ADMIN';
    this.actorId = options.actorId || `sdk_${this.role.toLowerCase()}`;
    this.actorEmail = options.actorEmail || `${this.role.toLowerCase()}@cbamforge.eu`;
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
    const data = contentType.includes('application/json') ? await res.json() : await res.text();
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

  calculateEmissions(payload) {
    return this.request('POST', '/api/calculate', payload);
  }

  validateEori(eori) {
    return this.request('POST', '/api/validate-eori', { eori });
  }

  listImporters(year = 2026) {
    return this.request('GET', `/api/importers?year=${encodeURIComponent(year)}`);
  }

  registerImporter(payload) {
    return this.request('POST', '/api/importers', payload);
  }

  registerInstallation(payload) {
    return this.request('POST', '/api/installations', payload);
  }

  submitEmissions(payload) {
    return this.request('POST', '/api/emissions', payload);
  }

  verifyEmissions(disclosureId, payload = {}) {
    return this.request('POST', `/api/emissions/${encodeURIComponent(disclosureId)}/verify`, payload);
  }

  recordImport(payload) {
    return this.request('POST', '/api/imports', payload);
  }

  purchaseCertificates(payload) {
    return this.request('POST', '/api/certificates/purchase', payload);
  }

  repurchaseCertificates(payload) {
    return this.request('POST', '/api/certificates/repurchase', payload);
  }

  submitSurrender(payload) {
    return this.request('POST', '/api/certificates/surrender', payload);
  }

  certifySurrender(surrenderId) {
    return this.request('POST', `/api/certificates/surrender/${encodeURIComponent(surrenderId)}/certify`, {});
  }

  draftDeclaration(payload) {
    return this.request('POST', '/api/declarations', payload);
  }

  certifyDeclaration(declarationId) {
    return this.request('POST', `/api/declarations/${encodeURIComponent(declarationId)}/certify`, {});
  }

  getDeclarationXml(declarationId) {
    return this.request('GET', `/api/declarations/${encodeURIComponent(declarationId)}/xml`);
  }

  evaluateCustomsGate(params = {}) {
    const qs = new URLSearchParams();
    if (params.importerId) qs.set('importerId', params.importerId);
    if (params.eori) qs.set('eori', params.eori);
    if (params.year || params.reportingYear) qs.set('year', String(params.year || params.reportingYear));
    if (params.cnCode) qs.set('cnCode', params.cnCode);
    if (params.netMassKg !== undefined) qs.set('netMassKg', String(params.netMassKg));
    return this.request('GET', `/api/customs-gate?${qs.toString()}`);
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

  createWebhook(payload) {
    return this.request('POST', '/api/webhooks', payload);
  }

  verifyAudit() {
    return this.request('GET', '/api/audit');
  }
}

function requireCbamCleared(options = {}) {
  const client = options.client || new CBAMForgeClient({ baseUrl: options.baseUrl });
  const resolveQuery =
    options.resolveQuery ||
    ((req) => ({
      eori: req.headers?.['x-eori'] || req.query?.eori || req.body?.eori,
      importerId: req.headers?.['x-importer-id'] || req.query?.importerId || req.body?.importerId,
      year: req.query?.year || req.body?.reportingYear || 2026,
      cnCode: req.query?.cnCode || req.body?.cnCode,
      netMassKg: req.query?.netMassKg || req.body?.netMassKg,
    }));

  return async function cbamCustomsGateMiddleware(req, res, next) {
    try {
      const q = resolveQuery(req);
      const { gate } = await client.evaluateCustomsGate(q);
      if (gate.decision !== 'PASS') {
        res.status(451).json({
          error: 'EU 2023/956 CBAM Customs Gate Blocked',
          code: 'CBAM_CUSTOMS_BLOCKED',
          gate,
        });
        return;
      }
      req.cbamGate = gate;
      next();
    } catch (err) {
      res.status(503).json({
        error: `CBAMForge gate unreachable: ${err.message}`,
        code: 'CBAM_GATE_ERROR',
      });
    }
  };
}

function cbamForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxAgeSeconds = options.maxAgeSeconds || 300;
  return function verifyCbamWebhook(req, res, next) {
    const rawBody =
      typeof req.rawBody === 'string'
        ? req.rawBody
        : Buffer.isBuffer(req.rawBody)
          ? req.rawBody.toString('utf8')
          : typeof req.body === 'string'
            ? req.body
            : JSON.stringify(req.body || {});
    const ts = req.headers?.['x-cbamforge-timestamp'];
    const sig = req.headers?.['x-cbamforge-signature'];
    const check = verifyWebhookSignature(rawBody, ts, sig, secrets, maxAgeSeconds);
    if (!check.valid) {
      res.status(401).json({
        error: `Invalid CBAMForge webhook signature: ${check.reason}`,
        code: 'WEBHOOK_SIGNATURE_INVALID',
      });
      return;
    }
    next();
  };
}

module.exports = {
  CBAMForgeClient,
  verifyCertificateWithJwks,
  verifyEmissionsCertificate,
  verifyDeclarationCertificate,
  verifySurrenderCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  requireCbamCleared,
  cbamForgeWebhookMiddleware,
};
