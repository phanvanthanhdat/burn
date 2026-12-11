'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');

function base64UrlDecode(str) {
  const normalized = String(str).replace(/-/g, '+').replace(/_/g, '/');
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  return Buffer.from(normalized + pad, 'base64');
}

function verifyCertificateOffline(certificateStr, expectedPrefix, jwks) {
  try {
    const parts = String(certificateStr || '').split('.');
    if (parts.length !== 3) return { valid: false, error: 'INVALID_CERTIFICATE_FORMAT' };
    const [prefix, payloadB64, sigB64] = parts;
    if (expectedPrefix && prefix !== expectedPrefix) {
      return { valid: false, error: `PREFIX_MISMATCH: expected ${expectedPrefix}, got ${prefix}` };
    }
    const payload = JSON.parse(base64UrlDecode(payloadB64).toString('utf8'));
    if (payload.certType !== prefix) {
      return { valid: false, error: 'CERT_TYPE_MISMATCH' };
    }
    const keys = Array.isArray(jwks) ? jwks : (jwks && Array.isArray(jwks.keys) ? jwks.keys : []);
    const matched = keys.find((k) => k.kid === payload.kid);
    if (!matched) return { valid: false, error: 'UNKNOWN_SIGNING_KID' };
    const pubKey = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: matched.x },
      format: 'jwk',
    });
    const ok = crypto.verify(
      null,
      Buffer.from(`${prefix}.${payloadB64}`, 'utf8'),
      pubKey,
      base64UrlDecode(sigB64)
    );
    if (!ok) return { valid: false, error: 'INVALID_ED25519_SIGNATURE' };
    return { valid: true, prefix, kid: matched.kid, payload };
  } catch (err) {
    return { valid: false, error: err.message };
  }
}

function verifyRpCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'EDRP1', jwks);
}

function verifyPresentationCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'EDVP1', jwks);
}

function verifyQtspCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'EDQT1', jwks);
}

function verifyQesCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'EDQS1', jwks);
}

function verifyIncidentCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'EDIN1', jwks);
}

function verifyWaiverCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'EDWA1', jwks);
}

function verifyPostureCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'EDPR1', jwks);
}

function verifyWebhookSignature(rawBody, signatureHeader, secrets, toleranceSec = 300) {
  const secretList = Array.isArray(secrets) ? secrets.filter(Boolean) : [secrets].filter(Boolean);
  if (secretList.length === 0 || !signatureHeader) {
    return { valid: false, error: 'MISSING_SIGNATURE_OR_SECRET' };
  }
  const parts = {};
  for (const token of String(signatureHeader).split(',')) {
    const eqIdx = token.indexOf('=');
    if (eqIdx === -1) continue;
    const k = token.slice(0, eqIdx).trim();
    const v = token.slice(eqIdx + 1).trim();
    if (k && v) parts[k] = v;
  }
  const timestamp = parts.t;
  const sigs = [parts.v1, parts.v1_prev].filter(Boolean);
  if (!timestamp || sigs.length === 0) {
    return { valid: false, error: 'MALFORMED_SIGNATURE_HEADER' };
  }
  const tsNum = Number(timestamp);
  if (!Number.isFinite(tsNum)) {
    return { valid: false, error: 'MALFORMED_TIMESTAMP' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - tsNum) > toleranceSec) {
    return { valid: false, error: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody || '');
  for (const secret of secretList) {
    const expected = crypto.createHmac('sha256', String(secret)).update(`${timestamp}.${bodyStr}`).digest('hex');
    const expBuf = Buffer.from(expected, 'hex');
    for (const candidate of sigs) {
      if (!/^[0-9a-f]+$/i.test(candidate) || candidate.length !== expected.length) continue;
      const candBuf = Buffer.from(candidate, 'hex');
      if (candBuf.length === expBuf.length && crypto.timingSafeEqual(expBuf, candBuf)) {
        return { valid: true, timestamp: tsNum };
      }
    }
  }
  return { valid: false, error: 'SIGNATURE_MISMATCH' };
}

class EidasForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:3100', apiKey = '' } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey;
  }

  request(method, routePath, body = null) {
    return new Promise((resolve, reject) => {
      const target = new URL(`${this.baseUrl}${routePath}`);
      const transport = target.protocol === 'https:' ? https : http;
      const payload = body !== null ? JSON.stringify(body) : null;
      const headers = {};
      if (this.apiKey) headers['X-API-Key'] = this.apiKey;
      if (payload !== null) {
        headers['Content-Type'] = 'application/json';
        headers['Content-Length'] = Buffer.byteLength(payload);
      }
      const req = transport.request(
        {
          hostname: target.hostname,
          port: target.port || (target.protocol === 'https:' ? 443 : 80),
          path: target.pathname + target.search,
          method,
          headers,
          timeout: 8000,
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            const raw = Buffer.concat(chunks).toString('utf8');
            let json = null;
            try {
              json = JSON.parse(raw);
            } catch {
              json = { raw };
            }
            if (res.statusCode >= 200 && res.statusCode < 300) {
              resolve(json);
            } else {
              const err = new Error((json && json.error) || `HTTP ${res.statusCode}`);
              err.status = res.statusCode;
              err.code = json && json.code;
              err.body = json;
              reject(err);
            }
          });
        }
      );
      req.on('timeout', () => {
        req.destroy();
        reject(new Error('Request timeout'));
      });
      req.on('error', reject);
      if (payload !== null) req.write(payload);
      req.end();
    });
  }

  getHealth() {
    return this.request('GET', '/api/health');
  }

  getJwks() {
    return this.request('GET', '/.well-known/jwks.json');
  }

  getOverview() {
    return this.request('GET', '/api/overview');
  }

  listRps() {
    return this.request('GET', '/api/rps');
  }

  registerRp(data) {
    return this.request('POST', '/api/rps', data);
  }

  certifyRp(rpId, notes = '') {
    return this.request('POST', `/api/rps/${rpId}/certify`, { notes });
  }

  getEidasGate(rpId) {
    return this.request('GET', `/api/rps/${rpId}/eidas-gate`);
  }

  verifyWalletPresentation(data) {
    return this.request('POST', '/api/verifications', data);
  }

  validateQes(data) {
    return this.request('POST', '/api/qes-validations', data);
  }

  runPostureRadar(force = false) {
    return this.request('POST', '/api/radar/run', { force });
  }
}

function requireEidasCompliant({ baseUrl, apiKey, rpId, getRpId } = {}) {
  const client = new EidasForgeClient({ baseUrl, apiKey });
  return async function eidasComplianceMiddleware(req, res, next) {
    try {
      const targetRpId = typeof getRpId === 'function' ? getRpId(req) : (rpId || (req.params && req.params.rpId) || req.headers['x-eidas-rp-id']);
      if (!targetRpId) {
        res.status(400).json({ error: 'Missing Relying Party ID for eIDAS 2.0 compliance gate', code: 'MISSING_RP_ID' });
        return;
      }
      const gate = await client.getEidasGate(targetRpId);
      if (gate.supervisoryFreeze) {
        res.status(423).json({
          error: 'EU eIDAS 2.0 Supervisory Freeze active — wallet acceptance halted',
          code: 'SUPERVISORY_FREEZE_ACTIVE',
          gate,
        });
        return;
      }
      if (gate.decision !== 'PASS') {
        res.status(451).json({
          error: 'Blocked under EU eIDAS 2.0 (Regulation EU 2024/1183) compliance gate',
          code: 'EIDAS2_COMPLIANCE_GATE_BLOCKED',
          gate,
        });
        return;
      }
      req.eidasGate = gate;
      next();
    } catch (err) {
      res.status(503).json({ error: err.message, code: 'EIDAS_GATE_UNAVAILABLE' });
    }
  };
}

function eidasForgeWebhookMiddleware({ secrets, toleranceSec = 300 } = {}) {
  return function verifyIncomingWebhook(req, res, next) {
    const header = req.headers['x-eidasforge-signature'];
    const rawBody = req.rawBody !== undefined ? req.rawBody : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const verdict = verifyWebhookSignature(rawBody, header, secrets, toleranceSec);
    if (!verdict.valid) {
      res.status(401).json({ error: 'Invalid eIDASForge webhook signature', code: verdict.error });
      return;
    }
    req.eidasWebhookVerified = verdict;
    next();
  };
}

module.exports = {
  EidasForgeClient,
  verifyCertificateOffline,
  verifyRpCertificate,
  verifyPresentationCertificate,
  verifyQtspCertificate,
  verifyQesCertificate,
  verifyIncidentCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireEidasCompliant,
  eidasForgeWebhookMiddleware,
};
