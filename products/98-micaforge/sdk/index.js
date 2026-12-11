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

function verifyCaspCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'MCAC1', jwks);
}

function verifyReserveCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'MCAR1', jwks);
}

function verifyWhitepaperCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'MCAW1', jwks);
}

function verifyTransferCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'MCAT1', jwks);
}

function verifyWaiverCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'MCAV1', jwks);
}

function verifyPostureCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'MCAP1', jwks);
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

class MiCAForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:3098', apiKey = '' } = {}) {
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
      req.on('error', reject);
      req.on('timeout', () => {
        req.destroy();
        reject(new Error('MiCAForge SDK request timeout'));
      });
      if (payload !== null) req.write(payload);
      req.end();
    });
  }

  getHealth() {
    return this.request('GET', '/api/health');
  }

  getJwks() {
    return this.request('GET', '/.well-known/micaforge-keys.json');
  }

  getOverview() {
    return this.request('GET', '/api/overview');
  }

  getMicaGate(caspId) {
    return this.request('GET', `/api/casps/${encodeURIComponent(caspId)}/mica-gate`);
  }

  listCasps() {
    return this.request('GET', '/api/casps');
  }

  registerCasp(body) {
    return this.request('POST', '/api/casps', body);
  }

  certifyCasp(caspId) {
    return this.request('POST', `/api/casps/${encodeURIComponent(caspId)}/certify`, {});
  }

  listReserves() {
    return this.request('GET', '/api/reserves');
  }

  createReserve(body) {
    return this.request('POST', '/api/reserves', body);
  }

  attestReserve(reserveId) {
    return this.request('POST', `/api/reserves/${encodeURIComponent(reserveId)}/attest`, {});
  }

  listWhitepapers() {
    return this.request('GET', '/api/whitepapers');
  }

  createWhitepaper(body) {
    return this.request('POST', '/api/whitepapers', body);
  }

  approveWhitepaper(wpId) {
    return this.request('POST', `/api/whitepapers/${encodeURIComponent(wpId)}/approve`, {});
  }

  listTransfers() {
    return this.request('GET', '/api/transfers');
  }

  createTransfer(body) {
    return this.request('POST', '/api/transfers', body);
  }

  verifyTransferProof(txId, body) {
    return this.request('POST', `/api/transfers/${encodeURIComponent(txId)}/verify-proof`, body);
  }

  runRadar() {
    return this.request('POST', '/api/radar/run', {});
  }

  getPublicPosture() {
    return this.request('GET', '/api/public/posture');
  }

  verifyAuditChain() {
    return this.request('GET', '/api/audit/verify');
  }
}

function sendMiddlewareJson(res, status, payload) {
  if (typeof res.status === 'function') {
    return res.status(status).json(payload);
  }
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
  return res;
}

function requireMicaCompliant({ client, baseUrl, apiKey, resolveCaspId } = {}) {
  const activeClient = client || new MiCAForgeClient({ baseUrl, apiKey });
  return async (req, res, next) => {
    try {
      const caspId =
        typeof resolveCaspId === 'function'
          ? resolveCaspId(req)
          : (req.params && req.params.caspId) ||
            (req.headers && req.headers['x-mica-casp-id']) ||
            (req.query && req.query.caspId);
      if (!caspId) {
        return sendMiddlewareJson(res, 400, {
          error: 'caspId is required for MiCA supervisory compliance gate',
          code: 'CASP_ID_REQUIRED',
        });
      }
      const gate = await activeClient.getMicaGate(caspId);
      if (gate.decision === 'FROZEN' || gate.supervisoryFreeze) {
        return sendMiddlewareJson(res, 423, {
          error: 'ESMA / NCA supervisory freeze is active; crypto-asset operations are locked',
          code: 'MICA_SUPERVISORY_FREEZE',
          gate,
        });
      }
      if (gate.decision !== 'PASS') {
        return sendMiddlewareJson(res, 451, {
          error: 'CASP blocked under EU MiCA (2023/1114) & TFR (2023/1113) supervisory compliance gate',
          code: 'MICA_GATE_BLOCKED',
          gate,
        });
      }
      req.micaGate = gate;
      return next();
    } catch (err) {
      return sendMiddlewareJson(res, err.status || 503, {
        error: err.message,
        code: err.code || 'MICA_GATE_ERROR',
      });
    }
  };
}

function micaForgeWebhookMiddleware({ secret, secrets, toleranceSec = 300 } = {}) {
  const combinedSecrets = [];
  if (secret) combinedSecrets.push(secret);
  if (Array.isArray(secrets)) {
    combinedSecrets.push(...secrets);
  } else if (secrets) {
    combinedSecrets.push(secrets);
  }
  return (req, res, next) => {
    const sig = req.headers && req.headers['x-micaforge-signature'];
    const rawBody =
      req.rawBody !== undefined
        ? req.rawBody
        : typeof req.body === 'string'
          ? req.body
          : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(rawBody, sig, combinedSecrets, toleranceSec);
    if (!check.valid) {
      return sendMiddlewareJson(res, 401, {
        error: check.error,
        code: 'INVALID_WEBHOOK_SIGNATURE',
      });
    }
    req.micaWebhook = check;
    return next();
  };
}

module.exports = {
  MiCAForgeClient,
  verifyCertificateOffline,
  verifyCaspCertificate,
  verifyReserveCertificate,
  verifyWhitepaperCertificate,
  verifyTransferCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireMicaCompliant,
  micaForgeWebhookMiddleware,
};
