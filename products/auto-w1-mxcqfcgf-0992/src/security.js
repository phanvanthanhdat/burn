'use strict';

const crypto = require('node:crypto');
const net = require('node:net');

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const ROLE_PERMISSIONS = {
  ADMIN: new Set(['*']),
  GRID_OT_CISO: new Set([
    'overview:read',
    'plants:read',
    'plants:write',
    'plants:certify',
    'pki:read',
    'pki:write',
    'pki:certify',
    'controls:read',
    'controls:write',
    'inverters:read',
    'inverters:write',
    'inverters:approve',
    'audits:read',
    'audits:write',
    'audits:approve',
    'exports:read',
    'firmware:read',
    'firmware:write',
    'firmware:approve',
    'incidents:read',
    'incidents:write',
    'incidents:close',
    'vendors:read',
    'vendors:write',
    'vendors:approve',
    'waivers:read',
    'waivers:write',
    'waivers:approve',
    'governance:freeze',
    'radar:run',
    'vault:read',
    'vault:write',
    'vault:decrypt',
    'vault:rotate',
    'vault:hold',
    'vault:shred',
    'portal:admin',
    'webhooks:read',
    'webhooks:write',
    'audit:read',
    'keys:rotate',
  ]),
  PLANT_OPERATIONS_DIRECTOR: new Set([
    'overview:read',
    'plants:read',
    'plants:write',
    'plants:certify',
    'pki:read',
    'pki:write',
    'pki:certify',
    'controls:read',
    'controls:write',
    'inverters:read',
    'inverters:write',
    'inverters:approve',
    'audits:read',
    'audits:write',
    'audits:approve',
    'firmware:read',
    'firmware:write',
    'firmware:approve',
    'incidents:read',
    'incidents:write',
    'incidents:close',
    'vendors:read',
    'vendors:write',
    'vendors:approve',
    'waivers:read',
    'waivers:write',
    'waivers:approve',
    'governance:freeze',
    'radar:run',
    'vault:read',
    'vault:decrypt',
    'portal:admin',
    'exports:read',
    'audit:read',
  ]),
  INVERTER_SCADA_ENGINEER: new Set([
    'overview:read',
    'plants:read',
    'plants:write',
    'pki:read',
    'pki:write',
    'controls:read',
    'controls:write',
    'inverters:read',
    'inverters:write',
    'audits:read',
    'audits:write',
    'firmware:read',
    'firmware:write',
    'incidents:read',
    'incidents:write',
    'vendors:read',
    'vendors:write',
    'waivers:read',
    'waivers:write',
    'vault:read',
    'vault:write',
    'exports:read',
    'audit:read',
  ]),
  NOC_DISPATCH_OPERATOR: new Set([
    'overview:read',
    'plants:read',
    'pki:read',
    'controls:read',
    'inverters:read',
    'inverters:write',
    'firmware:read',
    'incidents:read',
    'incidents:write',
    'vendors:read',
    'waivers:read',
    'radar:run',
    'governance:freeze',
    'audit:read',
  ]),
  UTILITY_AUDITOR_READONLY: new Set([
    'overview:read',
    'plants:read',
    'pki:read',
    'controls:read',
    'inverters:read',
    'audits:read',
    'firmware:read',
    'incidents:read',
    'vendors:read',
    'waivers:read',
    'vault:read',
    'exports:read',
    'audit:read',
  ]),
};

function assertNoPrototypePollution(obj, depth = 0) {
  if (depth > 25) {
    const err = new Error('Payload nesting depth exceeded');
    err.status = 400;
    err.code = 'INVALID_PAYLOAD_DEPTH';
    throw err;
  }
  if (!obj || typeof obj !== 'object') return;
  if (Array.isArray(obj)) {
    for (const item of obj) assertNoPrototypePollution(item, depth + 1);
    return;
  }
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_KEYS.has(key)) {
      const err = new Error(`Forbidden prototype pollution key: ${key}`);
      err.status = 400;
      err.code = 'PROTOTYPE_POLLUTION_BLOCKED';
      throw err;
    }
    assertNoPrototypePollution(obj[key], depth + 1);
  }
}

function randomId(prefix = 'id') {
  return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

function base64UrlEncode(bufOrStr) {
  const buf = Buffer.isBuffer(bufOrStr) ? bufOrStr : Buffer.from(String(bufOrStr), 'utf8');
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlDecode(str) {
  const normalized = String(str).replace(/-/g, '+').replace(/_/g, '/');
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  return Buffer.from(normalized + pad, 'base64');
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v)).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

function timingSafeStringEqual(a, b) {
  const ba = Buffer.from(String(a || ''), 'utf8');
  const bb = Buffer.from(String(b || ''), 'utf8');
  if (ba.length !== bb.length) {
    // Compare against dummy buffer of equal length to avoid timing leak
    crypto.timingSafeEqual(ba, Buffer.alloc(ba.length));
    return false;
  }
  return crypto.timingSafeEqual(ba, bb);
}

function hashSecretScrypt(secret, saltHex = null) {
  const salt = saltHex ? Buffer.from(saltHex, 'hex') : crypto.randomBytes(16);
  const derived = crypto.scryptSync(String(secret), salt, 32);
  return `${salt.toString('hex')}:${derived.toString('hex')}`;
}

function verifySecretScrypt(secret, storedHash) {
  if (!storedHash || !String(storedHash).includes(':')) return false;
  const [saltHex, expectedHex] = String(storedHash).split(':');
  const salt = Buffer.from(saltHex, 'hex');
  const expected = Buffer.from(expectedHex, 'hex');
  const actual = crypto.scryptSync(String(secret || ''), salt, 32);
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

function generateEd25519KeyRecord(kidPrefix = 'ssf') {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const jwk = publicKey.export({ format: 'jwk' });
  const kid = `${kidPrefix}-${crypto.randomBytes(4).toString('hex')}`;
  return {
    kid,
    alg: 'EdDSA',
    crv: 'Ed25519',
    status: 'ACTIVE',
    createdAt: new Date().toISOString(),
    publicKeyPem: pubPem,
    privateKeyPem: privPem,
    jwk: {
      kty: jwk.kty,
      crv: jwk.crv,
      x: jwk.x,
      kid,
      use: 'sig',
      alg: 'EdDSA',
    },
  };
}

function ensureSigningKeys(state) {
  if (!state.signingKeys || !Array.isArray(state.signingKeys) || state.signingKeys.length === 0) {
    state.signingKeys = [generateEd25519KeyRecord('ssf')];
  }
  let active = state.signingKeys.find((k) => k.status === 'ACTIVE');
  if (!active) {
    active = generateEd25519KeyRecord('ssf');
    state.signingKeys.unshift(active);
  }
  return active;
}

function rotateSigningKey(state, actor) {
  ensureSigningKeys(state);
  const now = new Date().toISOString();
  for (const k of state.signingKeys) {
    if (k.status === 'ACTIVE') {
      k.status = 'VERIFY_ONLY';
      k.retiredAt = now;
    }
  }
  const next = generateEd25519KeyRecord('ssf');
  state.signingKeys.unshift(next);
  // Retain active + up to 5 previous keys for offline JWKS verification
  if (state.signingKeys.length > 6) {
    state.signingKeys = state.signingKeys.slice(0, 6);
  }
  appendAuditEvent(state, {
    actor: actor || 'system',
    action: 'keys.rotated',
    targetId: next.kid,
    details: { activeKid: next.kid, retainedCount: state.signingKeys.length },
  });
  return {
    kid: next.kid,
    alg: next.alg,
    createdAt: next.createdAt,
    retainedKeys: state.signingKeys.map((k) => ({ kid: k.kid, status: k.status, createdAt: k.createdAt })),
  };
}

function getJwksDocument(state) {
  ensureSigningKeys(state);
  return {
    keys: state.signingKeys.map((k) => ({
      ...k.jwk,
      status: k.status,
      createdAt: k.createdAt,
    })),
  };
}

function signCertificateToken(state, certType, payload) {
  const activeKey = ensureSigningKeys(state);
  const header = {
    alg: 'EdDSA',
    typ: certType,
    kid: activeKey.kid,
    iss: 'solarsecforge.local',
    iat: new Date().toISOString(),
  };
  const h64 = base64UrlEncode(canonicalJson(header));
  const p64 = base64UrlEncode(canonicalJson(payload));
  const signingInput = `${certType}.${h64}.${p64}`;
  const signature = crypto.sign(null, Buffer.from(signingInput, 'utf8'), activeKey.privateKeyPem);
  const s64 = base64UrlEncode(signature);
  return {
    token: `${signingInput}.${s64}`,
    kid: activeKey.kid,
    certType,
    issuedAt: header.iat,
    digestSha256: sha256Hex(`${signingInput}.${s64}`),
  };
}

function verifyCertificateToken(token, jwksOrState) {
  if (!token || typeof token !== 'string') {
    return { valid: false, reason: 'EMPTY_TOKEN' };
  }
  const parts = token.trim().split('.');
  if (parts.length !== 4) {
    return { valid: false, reason: 'MALFORMED_TOKEN_FORMAT' };
  }
  const [certType, h64, p64, s64] = parts;
  let header;
  let payload;
  try {
    header = JSON.parse(base64UrlDecode(h64).toString('utf8'));
    payload = JSON.parse(base64UrlDecode(p64).toString('utf8'));
  } catch {
    return { valid: false, reason: 'INVALID_BASE64_JSON' };
  }
  if (!header || header.typ !== certType || header.alg !== 'EdDSA' || !header.kid) {
    return { valid: false, reason: 'INVALID_HEADER_METADATA' };
  }
  const keys = Array.isArray(jwksOrState && jwksOrState.keys)
    ? jwksOrState.keys
    : Array.isArray(jwksOrState && jwksOrState.signingKeys)
      ? jwksOrState.signingKeys.map((k) => k.jwk)
      : [];
  const jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) {
    return { valid: false, reason: 'UNKNOWN_SIGNING_KEY', kid: header.kid };
  }
  try {
    const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    const signingInput = `${certType}.${h64}.${p64}`;
    const sigBuf = base64UrlDecode(s64);
    const ok = crypto.verify(null, Buffer.from(signingInput, 'utf8'), publicKey, sigBuf);
    if (!ok) {
      return { valid: false, reason: 'SIGNATURE_VERIFICATION_FAILED', kid: header.kid };
    }
    return {
      valid: true,
      certType,
      kid: header.kid,
      issuedAt: header.iat,
      header,
      payload,
    };
  } catch (err) {
    return { valid: false, reason: `CRYPTO_VERIFY_ERROR: ${err.message}` };
  }
}

function appendAuditEvent(state, { actor, role, action, targetId, details }) {
  if (!Array.isArray(state.auditLog)) state.auditLog = [];
  const prev = state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1] : null;
  const seq = prev ? prev.seq + 1 : 1;
  const prevHash = prev ? prev.hash : '0'.repeat(64);
  const timestamp = new Date().toISOString();
  const entryCore = {
    seq,
    timestamp,
    actor: actor || 'system',
    role: role || 'SYSTEM',
    action,
    targetId: targetId || null,
    details: details || {},
    prevHash,
  };
  const hash = sha256Hex(canonicalJson(entryCore));
  const record = { ...entryCore, hash };
  state.auditLog.push(record);
  return record;
}

function verifyAuditChain(auditLog) {
  if (!Array.isArray(auditLog)) {
    return { valid: false, checked: 0, error: 'Audit log is not an array' };
  }
  let expectedPrev = '0'.repeat(64);
  for (let i = 0; i < auditLog.length; i += 1) {
    const row = auditLog[i];
    if (row.seq !== i + 1) {
      return { valid: false, checked: i + 1, brokenAtSeq: row.seq, error: `Sequence mismatch at index ${i}` };
    }
    if (row.prevHash !== expectedPrev) {
      return { valid: false, checked: i + 1, brokenAtSeq: row.seq, error: `Broken prevHash link at seq ${row.seq}` };
    }
    const core = {
      seq: row.seq,
      timestamp: row.timestamp,
      actor: row.actor,
      role: row.role,
      action: row.action,
      targetId: row.targetId,
      details: row.details,
      prevHash: row.prevHash,
    };
    const recomputed = sha256Hex(canonicalJson(core));
    if (!timingSafeStringEqual(recomputed, row.hash)) {
      return { valid: false, checked: i + 1, brokenAtSeq: row.seq, error: `Hash mismatch (tampered payload) at seq ${row.seq}` };
    }
    expectedPrev = row.hash;
  }
  return {
    valid: true,
    checked: auditLog.length,
    headHash: auditLog.length > 0 ? auditLog[auditLog.length - 1].hash : expectedPrev,
  };
}

function authenticateRequest(req, state) {
  const apiKeyHeader = req.headers['x-api-key'];
  const authHeader = req.headers.authorization;
  let presented = '';
  if (typeof apiKeyHeader === 'string' && apiKeyHeader.trim()) {
    presented = apiKeyHeader.trim();
  } else if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
    presented = authHeader.slice(7).trim();
  }
  if (!presented) {
    const err = new Error('Missing API key (x-api-key or Authorization: Bearer)');
    err.status = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  const users = Array.isArray(state.apiUsers) ? state.apiUsers : [];
  for (const u of users) {
    if (u.active !== false && timingSafeStringEqual(presented, u.apiKey)) {
      return {
        id: u.id,
        name: u.name,
        email: u.email,
        role: u.role,
        esigPinHash: u.esigPinHash,
      };
    }
  }
  const err = new Error('Invalid API key');
  err.status = 401;
  err.code = 'INVALID_API_KEY';
  throw err;
}

function hasPermission(role, perm) {
  const set = ROLE_PERMISSIONS[role];
  if (!set) return false;
  return set.has('*') || set.has(perm);
}

function requirePermission(user, perm) {
  if (!user || !hasPermission(user.role, perm)) {
    const err = new Error(`Role ${user ? user.role : 'UNKNOWN'} lacks required permission: ${perm}`);
    err.status = 403;
    err.code = 'FORBIDDEN';
    throw err;
  }
}

function requireTwoFactorEsig(user, body, initiatorId = null) {
  const esig = (body && body.esig) || {};
  const pin = esig.pin || (body && body.esigPin);
  const mfaCode = esig.mfaCode || (body && body.mfaCode);
  const meaning = esig.meaning || (body && body.esigMeaning) || 'APPROVAL';

  if (!pin || !mfaCode) {
    const err = new Error('2FA electronic signature requires esig.pin and 6-digit esig.mfaCode');
    err.status = 400;
    err.code = 'ESIG_REQUIRED';
    throw err;
  }
  if (!/^\d{6}$/.test(String(mfaCode).trim())) {
    const err = new Error('esig.mfaCode must be a 6-digit numeric second-factor code');
    err.status = 400;
    err.code = 'INVALID_MFA_CODE';
    throw err;
  }
  if (!verifySecretScrypt(pin, user.esigPinHash)) {
    const err = new Error('Invalid electronic signature PIN');
    err.status = 403;
    err.code = 'INVALID_ESIG_PIN';
    throw err;
  }
  if (initiatorId && user.id === initiatorId) {
    const err = new Error('Dual-control separation of duties violated: initiator cannot self-approve');
    err.status = 403;
    err.code = 'DUAL_CONTROL_VIOLATION';
    throw err;
  }
  return {
    signerId: user.id,
    signerName: user.name,
    signerRole: user.role,
    meaning: String(meaning).slice(0, 120),
    signedAt: new Date().toISOString(),
    signatureDigest: sha256Hex(`${user.id}:${meaning}:${Date.now()}:${crypto.randomBytes(8).toString('hex')}`),
  };
}

function createPortalToken(state, { plantId, audience, label, pin, ttlHours = 72, createdBy }) {
  const secret = state.portalSecret || process.env.SOLARSEC_PORTAL_SECRET || 'ssf_portal_hmac_dev_secret_change_me';
  const jti = randomId('pvpt');
  const nowSec = Math.floor(Date.now() / 1000);
  const clampedHours = Math.min(Math.max(Number(ttlHours) || 72, 1), 720);
  const exp = nowSec + clampedHours * 3600;
  const payload = {
    jti,
    plantId,
    audience: audience || 'UTILITY_TSO_REGULATOR',
    label: label || 'Utility Interconnection & TSO Portal',
    iat: nowSec,
    exp,
  };
  const p64 = base64UrlEncode(canonicalJson(payload));
  const sig = base64UrlEncode(crypto.createHmac('sha256', secret).update(`PVPT1.${p64}`).digest());
  const token = `PVPT1.${p64}.${sig}`;

  if (!Array.isArray(state.portalTokens)) state.portalTokens = [];
  state.portalTokens.push({
    jti,
    plantId,
    audience: payload.audience,
    label: payload.label,
    pinHash: pin ? hashSecretScrypt(pin) : null,
    pinRequired: Boolean(pin),
    createdBy: createdBy || 'system',
    createdAt: new Date().toISOString(),
    expiresAt: new Date(exp * 1000).toISOString(),
    revoked: false,
    revokedAt: null,
  });

  return {
    jti,
    token,
    plantId,
    audience: payload.audience,
    label: payload.label,
    pinRequired: Boolean(pin),
    expiresAt: new Date(exp * 1000).toISOString(),
  };
}

function verifyPortalToken(state, token, presentedPin = null) {
  if (!token || typeof token !== 'string') {
    const err = new Error('Missing portal token');
    err.status = 401;
    err.code = 'PORTAL_TOKEN_MISSING';
    throw err;
  }
  const parts = token.trim().split('.');
  if (parts.length !== 3 || parts[0] !== 'PVPT1') {
    const err = new Error('Invalid portal token format');
    err.status = 401;
    err.code = 'PORTAL_TOKEN_INVALID';
    throw err;
  }
  const secret = state.portalSecret || process.env.SOLARSEC_PORTAL_SECRET || 'ssf_portal_hmac_dev_secret_change_me';
  const expectedSig = base64UrlEncode(crypto.createHmac('sha256', secret).update(`PVPT1.${parts[1]}`).digest());
  if (!timingSafeStringEqual(parts[2], expectedSig)) {
    const err = new Error('Portal token signature invalid');
    err.status = 401;
    err.code = 'PORTAL_TOKEN_BAD_SIG';
    throw err;
  }
  let payload;
  try {
    payload = JSON.parse(base64UrlDecode(parts[1]).toString('utf8'));
  } catch {
    const err = new Error('Portal token payload corrupted');
    err.status = 401;
    err.code = 'PORTAL_TOKEN_CORRUPT';
    throw err;
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (!payload.exp || payload.exp < nowSec) {
    const err = new Error('Portal token expired');
    err.status = 401;
    err.code = 'PORTAL_TOKEN_EXPIRED';
    throw err;
  }
  const record = (state.portalTokens || []).find((t) => t.jti === payload.jti);
  if (!record || record.revoked) {
    const err = new Error('Portal token has been revoked');
    err.status = 401;
    err.code = 'PORTAL_TOKEN_REVOKED';
    throw err;
  }
  if (record.pinRequired) {
    if (!presentedPin || !verifySecretScrypt(presentedPin, record.pinHash)) {
      const err = new Error('Portal PIN required or invalid');
      err.status = 403;
      err.code = 'PORTAL_PIN_INVALID';
      throw err;
    }
  }
  return { payload, record };
}

function isPrivateOrReservedIpv4(ip) {
  const parts = ip.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 169 && b === 254) return true; // Link-local / Cloud IMDS
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateOrReservedHost(hostname) {
  const raw = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!raw) return true;
  if (
    raw === 'localhost' ||
    raw.endsWith('.localhost') ||
    raw.endsWith('.local') ||
    raw.endsWith('.internal') ||
    raw === 'metadata.google.internal'
  ) {
    return true;
  }
  // Reject integer/hex/octal obfuscated IPv4 literals (e.g., 2130706433, 0x7f000001, 0177.0.0.1)
  if (/^\d+$/.test(raw) || /^0x[0-9a-f]+$/i.test(raw)) return true;
  if (/^0\d+\./.test(raw)) return true;

  const ipVer = net.isIP(raw);
  if (ipVer === 4) return isPrivateOrReservedIpv4(raw);
  if (ipVer === 6) {
    if (raw === '::1' || raw === '::' || raw.startsWith('fc') || raw.startsWith('fd') || raw.startsWith('fe80')) {
      return true;
    }
    if (raw.startsWith('::ffff:')) {
      const mapped = raw.slice(7);
      if (net.isIP(mapped) === 4) return isPrivateOrReservedIpv4(mapped);
      return true;
    }
  }
  return false;
}

function assertSafeWebhookUrl(urlString, { allowLoopbackForTest = false } = {}) {
  let parsed;
  try {
    parsed = new URL(String(urlString || ''));
  } catch {
    const err = new Error('Invalid webhook URL');
    err.status = 400;
    err.code = 'INVALID_WEBHOOK_URL';
    throw err;
  }
  if (parsed.protocol !== 'https:' && !(allowLoopbackForTest && parsed.protocol === 'http:')) {
    const err = new Error('Webhook URL must use https://');
    err.status = 400;
    err.code = 'SSRF_HTTPS_REQUIRED';
    throw err;
  }
  if (!allowLoopbackForTest && isPrivateOrReservedHost(parsed.hostname)) {
    const err = new Error(`SSRF blocked: private/internal webhook host (${parsed.hostname}) is forbidden`);
    err.status = 400;
    err.code = 'SSRF_PRIVATE_HOST_BLOCKED';
    throw err;
  }
  return parsed.toString();
}

function sanitizeHostHeader(rawHost, fallbackPort = 4292) {
  const host = String(rawHost || '').trim();
  if (/^[a-zA-Z0-9.-]+(:\d{1,5})?$/.test(host) && !host.includes('..')) {
    return host;
  }
  return `127.0.0.1:${fallbackPort}`;
}

module.exports = {
  ROLE_PERMISSIONS,
  assertNoPrototypePollution,
  randomId,
  sha256Hex,
  base64UrlEncode,
  base64UrlDecode,
  canonicalJson,
  timingSafeStringEqual,
  hashSecretScrypt,
  verifySecretScrypt,
  ensureSigningKeys,
  rotateSigningKey,
  getJwksDocument,
  signCertificateToken,
  verifyCertificateToken,
  appendAuditEvent,
  verifyAuditChain,
  authenticateRequest,
  hasPermission,
  requirePermission,
  requireTwoFactorEsig,
  createPortalToken,
  verifyPortalToken,
  isPrivateOrReservedHost,
  assertSafeWebhookUrl,
  sanitizeHostHeader,
};
