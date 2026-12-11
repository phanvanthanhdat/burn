'use strict';

const crypto = require('node:crypto');
const net = require('node:net');

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const ROLE_PERMISSIONS = {
  ADMIN: new Set(['*']),
  COMPLIANCE_DIRECTOR: new Set([
    'overview:read',
    'products:read',
    'products:write',
    'suppliers:read',
    'suppliers:write',
    'substances:read',
    'substances:write',
    'substances:certify',
    'exemptions:read',
    'exemptions:write',
    'declarations:read',
    'declarations:write',
    'declarations:certify',
    'labreports:read',
    'labreports:write',
    'caps:read',
    'caps:write',
    'caps:certify',
    'scip:read',
    'scip:write',
    'scip:certify',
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
    'exports:read',
    'audit:read',
    'keys:rotate',
  ]),
  REGULATORY_MGR: new Set([
    'overview:read',
    'products:read',
    'products:write',
    'suppliers:read',
    'suppliers:write',
    'substances:read',
    'substances:write',
    'substances:certify',
    'exemptions:read',
    'exemptions:write',
    'declarations:read',
    'declarations:write',
    'declarations:certify',
    'labreports:read',
    'labreports:write',
    'caps:read',
    'caps:write',
    'caps:certify',
    'scip:read',
    'scip:write',
    'scip:certify',
    'waivers:read',
    'waivers:write',
    'waivers:approve',
    'radar:run',
    'vault:read',
    'vault:write',
    'vault:decrypt',
    'portal:admin',
    'exports:read',
    'audit:read',
  ]),
  MATERIALS_ENG: new Set([
    'overview:read',
    'products:read',
    'suppliers:read',
    'substances:read',
    'substances:write',
    'exemptions:read',
    'declarations:read',
    'declarations:write',
    'labreports:read',
    'labreports:write',
    'caps:read',
    'caps:write',
    'scip:read',
    'scip:write',
    'waivers:read',
    'waivers:write',
    'vault:read',
    'vault:write',
    'portal:admin',
    'exports:read',
    'audit:read',
  ]),
  EU_REGULATORY_MGR: new Set([
    'overview:read',
    'products:read',
    'products:write',
    'suppliers:read',
    'suppliers:write',
    'substances:read',
    'exemptions:read',
    'declarations:read',
    'declarations:write',
    'labreports:read',
    'labreports:write',
    'caps:read',
    'caps:write',
    'scip:read',
    'waivers:read',
    'vault:read',
    'vault:write',
    'exports:read',
    'audit:read',
  ]),
  AUDITOR: new Set([
    'overview:read',
    'products:read',
    'suppliers:read',
    'substances:read',
    'exemptions:read',
    'declarations:read',
    'labreports:read',
    'caps:read',
    'scip:read',
    'waivers:read',
    'vault:read',
    'exports:read',
    'audit:read',
  ]),
};

function randomId(prefix) {
  return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value ?? '')).digest('hex');
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? 'null' : canonicalJson(item))).join(',')}]`;
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

function assertNoPrototypePollution(obj, seen = new Set()) {
  if (!obj || typeof obj !== 'object') return;
  if (seen.has(obj)) return;
  seen.add(obj);
  if (Array.isArray(obj)) {
    for (const item of obj) assertNoPrototypePollution(item, seen);
    return;
  }
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_KEYS.has(key)) {
      const err = new Error(`Forbidden property key detected: ${key}`);
      err.status = 400;
      err.code = 'PROTOTYPE_POLLUTION_BLOCKED';
      throw err;
    }
    assertNoPrototypePollution(obj[key], seen);
  }
}

function toBigIntInt(value, fieldName = 'value', { allowNegative = false } = {}) {
  let out;
  if (typeof value === 'bigint') {
    out = value;
  } else if (typeof value === 'number') {
    if (!Number.isFinite(value) || !Number.isInteger(value)) {
      const err = new Error(`${fieldName} must be an integer value`);
      err.status = 400;
      err.code = 'INVALID_INTEGER_VALUE';
      throw err;
    }
    out = BigInt(value);
  } else if (typeof value === 'string' && /^-?\d+$/.test(value.trim())) {
    out = BigInt(value.trim());
  } else {
    const err = new Error(`${fieldName} must be an integer value`);
    err.status = 400;
    err.code = 'INVALID_INTEGER_VALUE';
    throw err;
  }
  if (!allowNegative && out < 0n) {
    const err = new Error(`${fieldName} must be non-negative`);
    err.status = 400;
    err.code = 'NEGATIVE_INTEGER_FORBIDDEN';
    throw err;
  }
  return out;
}

function divRoundHalfUp(numerator, denominator) {
  const num = BigInt(numerator);
  const den = BigInt(denominator);
  if (den === 0n) return 0n;
  const neg = (num < 0n) !== (den < 0n);
  const absNum = num < 0n ? -num : num;
  const absDen = den < 0n ? -den : den;
  const q = (absNum + absDen / 2n) / absDen;
  return neg ? -q : q;
}

function hasPermission(actor, perm) {
  if (!actor || !actor.role) return false;
  const perms = ROLE_PERMISSIONS[actor.role];
  if (!perms) return false;
  return perms.has('*') || perms.has(perm);
}

function canAccessRegion(actor, targetRegion) {
  if (!actor) return false;
  if (!actor.regionScope || actor.regionScope === 'ALL' || actor.regionScope === 'GLOBAL') return true;
  if (!targetRegion) return true;
  const allowed = Array.isArray(actor.regionScope)
    ? actor.regionScope.map((r) => String(r).toUpperCase())
    : String(actor.regionScope).split(',').map((r) => r.trim().toUpperCase());
  return allowed.includes(String(targetRegion).toUpperCase());
}

function actorLabel(actor) {
  if (!actor) return 'system';
  return actor.email || actor.name || actor.id || 'system';
}

function actorIdentity(actor) {
  if (!actor) return 'system';
  return String(actor.id || actor.email || actor.name || 'system').toLowerCase();
}

function securityHeaders() {
  return {
    'Content-Security-Policy':
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'geolocation=(), microphone=(), camera=()',
  };
}

function generateEd25519KeyRecord(kidPrefix = 'rfwk') {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubJwk = publicKey.export({ format: 'jwk' });
  const kid = `${kidPrefix}_${crypto.randomBytes(4).toString('hex')}`;
  return {
    kid,
    alg: 'EdDSA',
    kty: 'OKP',
    crv: 'Ed25519',
    x: pubJwk.x,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    createdAt: new Date().toISOString(),
  };
}

function ensureSigningKeys(state) {
  if (!state.security) state.security = {};
  if (!Array.isArray(state.security.signingKeys) || state.security.signingKeys.length === 0) {
    const active = generateEd25519KeyRecord('rfwk');
    state.security.signingKeys = [active];
    state.security.activeKid = active.kid;
  }
  if (!state.security.portalSecret) {
    state.security.portalSecret = crypto.randomBytes(32).toString('hex');
  }
  if (!Array.isArray(state.security.revokedPortalJtis)) {
    state.security.revokedPortalJtis = [];
  }
  return state.security;
}

function getActiveSigningKey(state) {
  const sec = ensureSigningKeys(state);
  return sec.signingKeys.find((k) => k.kid === sec.activeKid) || sec.signingKeys[0];
}

function rotateSigningKeys(state, actor) {
  const sec = ensureSigningKeys(state);
  const next = generateEd25519KeyRecord('rfwk');
  sec.signingKeys = [next, ...sec.signingKeys].slice(0, 2);
  sec.activeKid = next.kid;
  appendAudit(state, {
    action: 'security.jwks_rotated',
    actor,
    targetId: next.kid,
    details: { activeKid: next.kid, retainedKeys: sec.signingKeys.map((k) => k.kid) },
  });
  return getJwks(state);
}

function getJwks(state) {
  const sec = ensureSigningKeys(state);
  return {
    keys: sec.signingKeys.map((k) => ({
      kid: k.kid,
      kty: k.kty,
      crv: k.crv,
      alg: k.alg,
      use: 'sig',
      x: k.x,
      createdAt: k.createdAt,
    })),
  };
}

function signCertificate(state, prefix, payload) {
  const key = getActiveSigningKey(state);
  const issuedAt = new Date().toISOString();
  const header = { alg: 'EdDSA', typ: prefix, kid: key.kid };
  const body = { ...payload, certType: prefix, issuedAt };
  const h64 = Buffer.from(canonicalJson(header), 'utf8').toString('base64url');
  const p64 = Buffer.from(canonicalJson(body), 'utf8').toString('base64url');
  const signingInput = `${prefix}.${h64}.${p64}`;
  const sig = crypto.sign(null, Buffer.from(signingInput, 'utf8'), crypto.createPrivateKey(key.privateKeyPem));
  const s64 = sig.toString('base64url');
  return {
    token: `${signingInput}.${s64}`,
    prefix,
    kid: key.kid,
    issuedAt,
    payload: body,
  };
}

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

function hashPin(pin) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(pin), salt, 32).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifyPin(pin, storedHash) {
  if (typeof storedHash !== 'string' || !storedHash.startsWith('scrypt$')) return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3) return false;
  const [, salt, hex] = parts;
  const derived = crypto.scryptSync(String(pin), salt, 32);
  const expected = Buffer.from(hex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function issuePortalToken(state, claims, ttlSeconds = 3600) {
  const sec = ensureSigningKeys(state);
  const now = Math.floor(Date.now() / 1000);
  const jti = randomId('jti');
  const body = {
    ...claims,
    jti,
    iat: now,
    exp: now + ttlSeconds,
  };
  const p64 = Buffer.from(canonicalJson(body), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', sec.portalSecret).update(`RFSP1.${p64}`).digest('base64url');
  return { token: `RFSP1.${p64}.${sig}`, jti, expiresAt: new Date(body.exp * 1000).toISOString() };
}

function verifyPortalToken(state, token) {
  const sec = ensureSigningKeys(state);
  if (typeof token !== 'string') return { valid: false, code: 'INVALID_PORTAL_TOKEN' };
  const parts = token.trim().split('.');
  if (parts.length !== 3 || parts[0] !== 'RFSP1') return { valid: false, code: 'INVALID_PORTAL_TOKEN' };
  const [, p64, s64] = parts;
  const expected = crypto.createHmac('sha256', sec.portalSecret).update(`RFSP1.${p64}`).digest();
  const actual = Buffer.from(s64, 'base64url');
  if (expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) {
    return { valid: false, code: 'PORTAL_SIGNATURE_INVALID' };
  }
  let payload;
  try {
    payload = JSON.parse(Buffer.from(p64, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, code: 'MALFORMED_PORTAL_TOKEN' };
  }
  if (sec.revokedPortalJtis.includes(payload.jti)) {
    return { valid: false, code: 'PORTAL_TOKEN_REVOKED' };
  }
  if (payload.exp && Math.floor(Date.now() / 1000) > payload.exp) {
    return { valid: false, code: 'PORTAL_TOKEN_EXPIRED' };
  }
  return { valid: true, payload };
}

function isPrivateIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateIpv6(rawIp) {
  const ip = rawIp.toLowerCase().replace(/^\[|\]$/g, '');
  if (ip === '::1' || ip === '::' || ip.startsWith('fc') || ip.startsWith('fd') || ip.startsWith('fe80:')) {
    return true;
  }
  const v4Mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (v4Mapped) return isPrivateIpv4(v4Mapped[1]);
  const v4HexMapped = ip.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
  if (v4HexMapped) {
    const hi = parseInt(v4HexMapped[1], 16);
    const lo = parseInt(v4HexMapped[2], 16);
    const dotted = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
    return isPrivateIpv4(dotted);
  }
  return false;
}

function validateOutboundUrl(rawUrl, options = {}) {
  const allowLocalhost = Boolean(options.allowLocalhost);
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return { allowed: false, code: 'SSRF_INVALID_URL', reason: 'URL is required' };
  }
  const trimmed = rawUrl.trim();
  const protoMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//);
  if (!protoMatch) {
    return { allowed: false, code: 'SSRF_PROTOCOL_BLOCKED', reason: 'Missing or invalid protocol' };
  }
  const protocol = protoMatch[1].toLowerCase();
  if (protocol !== 'http' && protocol !== 'https') {
    return { allowed: false, code: 'SSRF_PROTOCOL_BLOCKED', reason: `Disallowed protocol: ${protocol}` };
  }

  const afterProto = trimmed.slice(protoMatch[0].length);
  const authority = afterProto.split(/[/?#]/)[0];
  if (authority.includes('@')) {
    return { allowed: false, code: 'SSRF_CREDENTIALS_BLOCKED', reason: 'Embedded URL credentials are forbidden' };
  }

  const rawHost = authority.startsWith('[')
    ? authority.slice(0, authority.indexOf(']') + 1)
    : authority.split(':')[0];

  if (!rawHost) {
    return { allowed: false, code: 'SSRF_INVALID_URL', reason: 'Empty hostname' };
  }

  if (/^\d+$/.test(rawHost) || /^0x[0-9a-f]+$/i.test(rawHost)) {
    return { allowed: false, code: 'SSRF_OBFUSCATED_IP_BLOCKED', reason: 'Numeric/hex obfuscated IP blocked' };
  }
  if (/^[0-9a-fx.]+$/i.test(rawHost) && rawHost.includes('.')) {
    const segs = rawHost.split('.');
    if (segs.some((s) => /^0x/i.test(s) || (/^0\d+$/.test(s) && s.length > 1))) {
      return { allowed: false, code: 'SSRF_OBFUSCATED_IP_BLOCKED', reason: 'Octal/hex IPv4 segment blocked' };
    }
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { allowed: false, code: 'SSRF_INVALID_URL', reason: 'Malformed URL' };
  }

  const host = parsed.hostname.toLowerCase();
  const bareHost = host.replace(/^\[|\]$/g, '');
  if (
    bareHost === 'metadata.google.internal' ||
    bareHost === 'metadata.goog' ||
    bareHost === '169.254.169.254' ||
    bareHost.endsWith('.internal')
  ) {
    if (bareHost === '169.254.169.254') {
      return { allowed: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: 'Cloud metadata IP blocked' };
    }
    return { allowed: false, code: 'SSRF_METADATA_BLOCKED', reason: 'Internal/cloud metadata host blocked' };
  }

  const isLocal = bareHost === 'localhost' || bareHost === '127.0.0.1' || bareHost === '::1';
  if (isLocal && allowLocalhost) {
    return { allowed: true, url: parsed.toString() };
  }
  if (isLocal) {
    return { allowed: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: 'Localhost access blocked' };
  }

  const ipVer = net.isIP(bareHost);
  if (ipVer === 4 && isPrivateIpv4(bareHost)) {
    return { allowed: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: 'Private IPv4 range blocked' };
  }
  if (ipVer === 6 && isPrivateIpv6(bareHost)) {
    return { allowed: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: 'Private/loopback/mapped IPv6 blocked' };
  }

  return { allowed: true, url: parsed.toString() };
}

function appendAudit(state, entry) {
  if (!Array.isArray(state.auditLog)) state.auditLog = [];
  const prevHash = state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1].hash : 'GENESIS';
  const record = {
    seq: state.auditLog.length + 1,
    id: randomId('aud'),
    timestamp: new Date().toISOString(),
    action: String(entry.action || 'unknown'),
    actor: actorLabel(entry.actor),
    actorRole: entry.actor?.role || 'SYSTEM',
    regionCode: entry.regionCode || null,
    targetId: entry.targetId || null,
    details: entry.details || {},
    prevHash,
  };
  record.hash = sha256Hex(
    canonicalJson({
      seq: record.seq,
      id: record.id,
      timestamp: record.timestamp,
      action: record.action,
      actor: record.actor,
      actorRole: record.actorRole,
      regionCode: record.regionCode,
      targetId: record.targetId,
      details: record.details,
      prevHash: record.prevHash,
    })
  );
  state.auditLog.push(record);
  return record;
}

function verifyAuditChain(auditLog) {
  if (!Array.isArray(auditLog)) return { valid: false, count: 0, reason: 'NOT_AN_ARRAY' };
  let prevHash = 'GENESIS';
  for (let i = 0; i < auditLog.length; i++) {
    const rec = auditLog[i];
    if (rec.prevHash !== prevHash) {
      return { valid: false, count: auditLog.length, brokenAtSeq: rec.seq, reason: 'PREV_HASH_MISMATCH' };
    }
    const expected = sha256Hex(
      canonicalJson({
        seq: rec.seq,
        id: rec.id,
        timestamp: rec.timestamp,
        action: rec.action,
        actor: rec.actor,
        actorRole: rec.actorRole,
        regionCode: rec.regionCode,
        targetId: rec.targetId,
        details: rec.details,
        prevHash: rec.prevHash,
      })
    );
    if (rec.hash !== expected) {
      return { valid: false, count: auditLog.length, brokenAtSeq: rec.seq, reason: 'HASH_TAMPER_DETECTED' };
    }
    prevHash = rec.hash;
  }
  return { valid: true, count: auditLog.length, headHash: prevHash };
}

module.exports = {
  ROLE_PERMISSIONS,
  randomId,
  sha256Hex,
  canonicalJson,
  assertNoPrototypePollution,
  toBigIntInt,
  divRoundHalfUp,
  hasPermission,
  canAccessRegion,
  actorLabel,
  actorIdentity,
  securityHeaders,
  ensureSigningKeys,
  rotateSigningKeys,
  getJwks,
  signCertificate,
  verifyCertificateWithJwks,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  validateOutboundUrl,
  appendAudit,
  verifyAuditChain,
};
