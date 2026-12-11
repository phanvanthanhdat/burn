'use strict';

const crypto = require('node:crypto');
const net = require('node:net');

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const KEY_PREFIX_TO_ROLE = {
  sfg_adm_: 'admin',
  sfg_cs_: 'cs_pm',
  sfg_pub_: 'public_widget',
  sfg_obs_: 'observer'
};

function randomId(prefix = 'id') {
  return `${prefix}_${crypto.randomBytes(8).toString('hex')}`;
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value ?? '')).digest('hex');
}

function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function sanitizeObject(input, depth = 0) {
  if (depth > 14) return null;
  if (input === null || input === undefined) return input;
  if (typeof input !== 'object') return input;
  if (Array.isArray(input)) {
    return input.map((item) => sanitizeObject(item, depth + 1));
  }
  const out = {};
  for (const [k, v] of Object.entries(input)) {
    if (FORBIDDEN_KEYS.has(k)) continue;
    out[k] = sanitizeObject(v, depth + 1);
  }
  return out;
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function csvSafeCell(value) {
  let str = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  const escaped = str.replace(/"/g, '""');
  return `"${escaped}"`;
}

function hashPin(pin) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(pin), salt, 32).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifyPin(pin, storedHash) {
  if (!storedHash || typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, expectedHex] = parts;
  const derivedHex = crypto.scryptSync(String(pin ?? ''), salt, 32).toString('hex');
  return timingSafeEqualStr(derivedHex, expectedHex);
}

function generateApiKey(role = 'cs_pm') {
  const prefixMap = {
    admin: 'sfg_adm_',
    cs_pm: 'sfg_cs_',
    public_widget: 'sfg_pub_',
    observer: 'sfg_obs_'
  };
  const prefix = prefixMap[role] || 'sfg_cs_';
  const raw = `${prefix}${crypto.randomBytes(20).toString('hex')}`;
  return {
    raw,
    prefix: raw.slice(0, 15),
    hash: sha256Hex(raw),
    role: KEY_PREFIX_TO_ROLE[prefix] || role
  };
}

function resolveRoleFromKeyPrefix(rawKey) {
  if (typeof rawKey !== 'string') return null;
  for (const [prefix, role] of Object.entries(KEY_PREFIX_TO_ROLE)) {
    if (rawKey.startsWith(prefix)) return role;
  }
  return null;
}

function signToken(payload, secret, ttlSeconds = 86400 * 30, typ = 'SFPT1') {
  const nowSec = Math.floor(Date.now() / 1000);
  const fullPayload = {
    ...payload,
    jti: payload.jti || randomId('jti'),
    iat: nowSec,
    exp: nowSec + Math.max(60, Number(ttlSeconds) || 3600)
  };
  const headerB64 = Buffer.from(JSON.stringify({ alg: 'HS256', typ })).toString('base64url');
  const payloadB64 = Buffer.from(JSON.stringify(fullPayload)).toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(`${headerB64}.${payloadB64}`).digest('base64url');
  return {
    token: `${headerB64}.${payloadB64}.${sig}`,
    payload: fullPayload
  };
}

function verifyToken(token, secret, revokedJtis = [], expectedTyp = null) {
  if (!token || typeof token !== 'string') {
    return { valid: false, code: 'TOKEN_MISSING', error: 'Missing token' };
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    return { valid: false, code: 'TOKEN_INVALID', error: 'Malformed token' };
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, code: 'TOKEN_INVALID', error: 'Unreadable token encoding' };
  }
  if (header.alg !== 'HS256') {
    return { valid: false, code: 'TOKEN_ALG_UNSUPPORTED', error: 'Unsupported token algorithm' };
  }
  if (expectedTyp && header.typ !== expectedTyp) {
    return { valid: false, code: 'TOKEN_TYPE_MISMATCH', error: `Expected token type ${expectedTyp}` };
  }
  const expectedSig = crypto.createHmac('sha256', secret).update(`${headerB64}.${payloadB64}`).digest('base64url');
  if (!timingSafeEqualStr(sigB64, expectedSig)) {
    return { valid: false, code: 'TOKEN_SIGNATURE_INVALID', error: 'Invalid token signature' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (payload.exp && nowSec > payload.exp) {
    return { valid: false, code: 'TOKEN_EXPIRED', error: 'Token has expired' };
  }
  if (payload.jti && Array.isArray(revokedJtis) && revokedJtis.includes(payload.jti)) {
    return { valid: false, code: 'TOKEN_REVOKED', error: 'Token has been revoked' };
  }
  return { valid: true, header, payload };
}

function generateEd25519Keypair(kid = null) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicJwk = publicKey.export({ format: 'jwk' });
  const privatePem = privateKey.export({ format: 'pem', type: 'pkcs8' });
  const publicPem = publicKey.export({ format: 'pem', type: 'spki' });
  const keyId = kid || `sfg_ed_${crypto.randomBytes(6).toString('hex')}`;
  return {
    kid: keyId,
    alg: 'EdDSA',
    crv: 'Ed25519',
    status: 'active',
    createdAt: new Date().toISOString(),
    privatePem,
    publicPem,
    jwk: {
      kid: keyId,
      kty: publicJwk.kty,
      crv: publicJwk.crv,
      x: publicJwk.x,
      use: 'sig',
      alg: 'EdDSA'
    }
  };
}

function signAttestationCertificate(claims, activeKey) {
  if (!activeKey || !activeKey.privatePem) {
    throw new Error('Active Ed25519 signing key missing');
  }
  const header = {
    alg: 'EdDSA',
    typ: 'SFAC1',
    kid: activeKey.kid
  };
  const headerB64 = Buffer.from(JSON.stringify(header)).toString('base64url');
  const payloadB64 = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, 'utf8');
  const keyObj = crypto.createPrivateKey(activeKey.privatePem);
  const sig = crypto.sign(null, signingInput, keyObj).toString('base64url');
  return {
    token: `${headerB64}.${payloadB64}.${sig}`,
    kid: activeKey.kid,
    header,
    claims
  };
}

function verifyAttestationCertificate(token, signingKeys) {
  if (!token || typeof token !== 'string') {
    return { valid: false, code: 'CERT_MISSING', error: 'Missing certificate token' };
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    return { valid: false, code: 'CERT_MALFORMED', error: 'Malformed certificate token' };
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header;
  let claims;
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    claims = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, code: 'CERT_DECODE_ERROR', error: 'Failed to decode certificate' };
  }
  if (header.alg !== 'EdDSA' || header.typ !== 'SFAC1') {
    return { valid: false, code: 'CERT_TYPE_INVALID', error: 'Invalid certificate header' };
  }
  const keyList = Array.isArray(signingKeys) ? signingKeys : (signingKeys && Array.isArray(signingKeys.keys) ? signingKeys.keys : []);
  const matched = keyList.find((k) => k.kid === header.kid);
  if (!matched) {
    return { valid: false, code: 'CERT_KEY_NOT_FOUND', error: `Signing key ${header.kid} not found` };
  }
  let pubKeyObj;
  try {
    if (matched.publicPem) {
      pubKeyObj = crypto.createPublicKey(matched.publicPem);
    } else if (matched.jwk) {
      pubKeyObj = crypto.createPublicKey({ key: matched.jwk, format: 'jwk' });
    } else if (matched.kty === 'OKP' && matched.x) {
      pubKeyObj = crypto.createPublicKey({ key: matched, format: 'jwk' });
    } else {
      return { valid: false, code: 'CERT_KEY_UNUSABLE', error: 'Key has no usable public representation' };
    }
  } catch {
    return { valid: false, code: 'CERT_KEY_PARSE_ERROR', error: 'Could not parse public key' };
  }
  const ok = crypto.verify(
    null,
    Buffer.from(`${headerB64}.${payloadB64}`, 'utf8'),
    pubKeyObj,
    Buffer.from(sigB64, 'base64url')
  );
  if (!ok) {
    return { valid: false, code: 'CERT_SIGNATURE_INVALID', error: 'Ed25519 signature verification failed' };
  }
  return { valid: true, header, claims, kid: header.kid };
}

function isPrivateIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function isBlockedHostnameOrIp(hostname, allowLoopback = false) {
  const host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return { blocked: true, reason: 'Empty hostname' };

  if (host === 'metadata.google.internal' || host === 'metadata' || host.endsWith('.internal') || host.endsWith('.local')) {
    return { blocked: true, reason: 'Cloud metadata or internal hostname blocked' };
  }

  if (host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '0:0:0:0:0:0:0:1') {
    if (allowLoopback) return { blocked: false };
    return { blocked: true, reason: 'Loopback address blocked by SSRF guard' };
  }

  if (host.startsWith('::ffff:')) {
    const mapped = host.slice(7);
    if (net.isIP(mapped) === 4) {
      if ((mapped === '127.0.0.1') && allowLoopback) return { blocked: false };
      if (isPrivateIpv4(mapped)) return { blocked: true, reason: 'IPv4-mapped private IPv6 blocked by SSRF guard' };
    } else if (/^[0-9a-f]{1,4}:[0-9a-f]{1,4}$/.test(mapped)) {
      const [hi, lo] = mapped.split(':').map((x) => parseInt(x, 16));
      const ipv4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
      if (ipv4 === '127.0.0.1' && allowLoopback) return { blocked: false };
      if (isPrivateIpv4(ipv4)) return { blocked: true, reason: 'Hex IPv4-mapped private IPv6 blocked by SSRF guard' };
    }
  }

  const ipVer = net.isIP(host);
  if (ipVer === 4) {
    if (isPrivateIpv4(host)) {
      return { blocked: true, reason: `Private/reserved IPv4 (${host}) blocked by SSRF guard` };
    }
  } else if (ipVer === 6) {
    if (host === '::' || host.startsWith('fc') || host.startsWith('fd') || host.startsWith('fe80') || host.startsWith('ff')) {
      return { blocked: true, reason: `Private/link-local IPv6 (${host}) blocked by SSRF guard` };
    }
  }

  return { blocked: false };
}

function assertSafeWebhookUrl(rawUrl, options = {}) {
  const allowLoopback = Boolean(options.allowLoopback);
  let parsed;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    const err = new Error('Invalid webhook URL');
    err.statusCode = 400;
    err.code = 'INVALID_WEBHOOK_URL';
    throw err;
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    const err = new Error('Webhook URL must use http or https protocol');
    err.statusCode = 400;
    err.code = 'INVALID_WEBHOOK_PROTOCOL';
    throw err;
  }
  if (parsed.username || parsed.password) {
    const err = new Error('Webhook URL must not embed credentials');
    err.statusCode = 400;
    err.code = 'WEBHOOK_CREDENTIALS_FORBIDDEN';
    throw err;
  }
  const check = isBlockedHostnameOrIp(parsed.hostname, allowLoopback);
  if (check.blocked) {
    const err = new Error(check.reason || 'Webhook target blocked by SSRF policy');
    err.statusCode = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }
  return parsed.toString();
}

function maskEmail(email) {
  if (!email || typeof email !== 'string' || !email.includes('@')) return null;
  const [local, domain] = email.split('@');
  const shown = local.length <= 2 ? `${local[0] || '*'}*` : `${local.slice(0, 2)}***`;
  return `${shown}@${domain}`;
}

function hashRespondentId(rawId, salt = 'surveyforge-default-salt') {
  return `rsp_${sha256Hex(`${salt}:${String(rawId || '').trim().toLowerCase()}`).slice(0, 16)}`;
}

function appendAudit(state, action, actor, details = {}) {
  if (!Array.isArray(state.auditLog)) state.auditLog = [];
  const prevHash = state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1].hash : 'GENESIS';
  const entry = {
    seq: state.auditLog.length + 1,
    id: randomId('aud'),
    ts: new Date().toISOString(),
    action: String(action || 'unknown'),
    actor: String(actor || 'system'),
    details: sanitizeObject(details),
    prevHash
  };
  const canonical = JSON.stringify({
    seq: entry.seq,
    id: entry.id,
    ts: entry.ts,
    action: entry.action,
    actor: entry.actor,
    details: entry.details,
    prevHash: entry.prevHash
  });
  entry.hash = sha256Hex(canonical);
  state.auditLog.push(entry);
  return entry;
}

function verifyAuditChain(auditLog) {
  if (!Array.isArray(auditLog)) {
    return { valid: false, totalEntries: 0, brokenAt: 0, error: 'Audit log is not an array' };
  }
  let expectedPrev = 'GENESIS';
  for (let i = 0; i < auditLog.length; i++) {
    const e = auditLog[i];
    if (e.prevHash !== expectedPrev) {
      return {
        valid: false,
        totalEntries: auditLog.length,
        brokenAt: i,
        error: `prevHash mismatch at seq ${e.seq || i + 1}`
      };
    }
    const canonical = JSON.stringify({
      seq: e.seq,
      id: e.id,
      ts: e.ts,
      action: e.action,
      actor: e.actor,
      details: e.details,
      prevHash: e.prevHash
    });
    const recomputed = sha256Hex(canonical);
    if (recomputed !== e.hash) {
      return {
        valid: false,
        totalEntries: auditLog.length,
        brokenAt: i,
        error: `hash tampering detected at seq ${e.seq || i + 1}`
      };
    }
    expectedPrev = e.hash;
  }
  return {
    valid: true,
    totalEntries: auditLog.length,
    headHash: auditLog.length > 0 ? auditLog[auditLog.length - 1].hash : 'GENESIS'
  };
}

module.exports = {
  KEY_PREFIX_TO_ROLE,
  randomId,
  sha256Hex,
  timingSafeEqualStr,
  sanitizeObject,
  escapeHtml,
  csvSafeCell,
  hashPin,
  verifyPin,
  generateApiKey,
  resolveRoleFromKeyPrefix,
  signToken,
  verifyToken,
  generateEd25519Keypair,
  signAttestationCertificate,
  verifyAttestationCertificate,
  assertSafeWebhookUrl,
  maskEmail,
  hashRespondentId,
  appendAudit,
  verifyAuditChain
};
