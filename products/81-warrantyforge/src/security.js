'use strict';

const crypto = require('node:crypto');
const net = require('node:net');

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const SERVICE_REGIONS = {
  NA: new Set(['US', 'CA', 'MX']),
  EMEA: new Set(['GB', 'DE', 'FR', 'NL', 'IE', 'SE', 'CH', 'ES', 'IT', 'PL', 'AE', 'ZA', 'BE', 'AT', 'DK', 'NO']),
  APAC: new Set(['JP', 'SG', 'VN', 'AU', 'KR', 'NZ', 'IN', 'TW', 'HK', 'TH', 'MY', 'ID']),
  LATAM: new Set(['BR', 'AR', 'CL', 'CO', 'PE']),
};

const ROLE_PERMISSIONS = {
  ADMIN: new Set(['*']),
  WARRANTY_DIRECTOR: new Set([
    'overview:read',
    'customer:read',
    'customer:write',
    'policy:read',
    'policy:write',
    'policy:publish',
    'serial:read',
    'serial:write',
    'claim:read',
    'claim:write',
    'claim:inspect',
    'claim:certify',
    'recovery:read',
    'recovery:write',
    'recovery:certify',
    'reserve:read',
    'reserve:write',
    'reserve:certify',
    'waiver:read',
    'waiver:write',
    'waiver:approve',
    'vault:read',
    'vault:write',
    'vault:decrypt',
    'vault:legal_hold',
    'portal:manage',
    'freeze:manage',
    'radar:run',
    'export:read',
    'audit:read',
    'webhook:read',
    'webhook:write',
    'gate:read',
  ]),
  FINANCE_CONTROLLER: new Set([
    'overview:read',
    'customer:read',
    'policy:read',
    'serial:read',
    'claim:read',
    'claim:certify',
    'recovery:read',
    'recovery:write',
    'recovery:certify',
    'reserve:read',
    'reserve:write',
    'reserve:certify',
    'waiver:read',
    'waiver:write',
    'waiver:approve',
    'vault:read',
    'vault:write',
    'vault:decrypt',
    'vault:legal_hold',
    'freeze:manage',
    'radar:run',
    'export:read',
    'audit:read',
    'webhook:read',
    'gate:read',
  ]),
  RMA_ENGINEER: new Set([
    'overview:read',
    'customer:read',
    'customer:write',
    'policy:read',
    'policy:write',
    'serial:read',
    'serial:write',
    'claim:read',
    'claim:write',
    'claim:inspect',
    'recovery:read',
    'recovery:write',
    'reserve:read',
    'waiver:read',
    'waiver:write',
    'vault:read',
    'vault:write',
    'radar:run',
    'export:read',
    'gate:read',
  ]),
  REGIONAL_SERVICE_MGR: new Set([
    'overview:read',
    'customer:read',
    'policy:read',
    'serial:read',
    'serial:write',
    'claim:read',
    'claim:write',
    'claim:inspect',
    'recovery:read',
    'export:read',
    'gate:read',
  ]),
  AUDITOR: new Set([
    'overview:read',
    'customer:read',
    'policy:read',
    'serial:read',
    'claim:read',
    'recovery:read',
    'reserve:read',
    'waiver:read',
    'vault:read',
    'export:read',
    'audit:read',
    'gate:read',
  ]),
};

function randomId(prefix = 'id') {
  return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

function toBigIntCents(value, fieldName = 'amountCents') {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || !Number.isInteger(value)) {
      const err = new Error(`${fieldName} must be an integer cent value`);
      err.status = 400;
      err.code = 'INVALID_INTEGER_CENTS';
      throw err;
    }
    return BigInt(value);
  }
  if (typeof value === 'string' && /^-?\d+$/.test(value.trim())) {
    return BigInt(value.trim());
  }
  const err = new Error(`${fieldName} must be an integer cent value`);
  err.status = 400;
  err.code = 'INVALID_INTEGER_CENTS';
  throw err;
}

function divRoundHalfUp(numerator, denominator) {
  const num = BigInt(numerator);
  const den = BigInt(denominator);
  if (den <= 0n) {
    const err = new Error('Denominator must be positive');
    err.status = 400;
    err.code = 'INVALID_DENOMINATOR';
    throw err;
  }
  if (num >= 0n) {
    return (num + den / 2n) / den;
  }
  return -((-num + den / 2n) / den);
}

function assertNoPrototypePollution(value, depth = 0) {
  if (depth > 25 || value === null || typeof value !== 'object') return;
  if (Array.isArray(value)) {
    for (const item of value) assertNoPrototypePollution(item, depth + 1);
    return;
  }
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_KEYS.has(key)) {
      const err = new Error(`Forbidden property key: ${key}`);
      err.status = 400;
      err.code = 'PROTOTYPE_POLLUTION_BLOCKED';
      throw err;
    }
    assertNoPrototypePollution(value[key], depth + 1);
  }
}

function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(typeof value === 'bigint' ? value.toString() : value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalStringify(v)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(',')}}`;
}

function sha256Hex(input) {
  return crypto
    .createHash('sha256')
    .update(Buffer.isBuffer(input) ? input : (typeof input === 'string' ? input : canonicalStringify(input)))
    .digest('hex');
}

function base64UrlEncode(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlDecode(str) {
  const padded = String(str).replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + '='.repeat(padLen), 'base64');
}

function timingSafeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function actorLabel(actor) {
  if (!actor) return 'system';
  if (typeof actor === 'string') return actor;
  return actor.name || actor.email || actor.id || actor.role || 'unknown';
}

function actorIdentity(actor) {
  if (!actor) return 'system';
  if (typeof actor === 'string') return actor.trim().toLowerCase();
  return String(actor.id || actor.email || actor.name || 'unknown').trim().toLowerCase();
}

function hasPermission(actor, perm) {
  if (!actor || !actor.role) return false;
  const perms = ROLE_PERMISSIONS[actor.role];
  if (!perms) return false;
  return perms.has('*') || perms.has(perm);
}

function resolveRegionForCountry(countryCode) {
  const cc = String(countryCode || '').toUpperCase();
  for (const [region, set] of Object.entries(SERVICE_REGIONS)) {
    if (set.has(cc)) return region;
  }
  return 'ROW';
}

function canAccessRegion(actor, countryOrRegion, explicitRegion = null) {
  if (!actor) return false;
  const scope = String(actor.regionScope || 'GLOBAL').toUpperCase();
  if (scope === 'GLOBAL') return true;
  const country = String(countryOrRegion || '').toUpperCase();
  const region = explicitRegion ? String(explicitRegion).toUpperCase() : resolveRegionForCountry(country);
  if (scope === region || scope === country) return true;
  if (SERVICE_REGIONS[scope] && SERVICE_REGIONS[scope].has(country)) return true;
  return false;
}

function securityHeaders(extra = {}) {
  return {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'geolocation=(), microphone=(), camera=()',
    'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
    'Cache-Control': 'no-store',
    ...extra,
  };
}

function generateEd25519KeyRecord(kidPrefix = 'wf_key') {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubJwk = publicKey.export({ format: 'jwk' });
  const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' });
  const kid = `${kidPrefix}_${crypto.randomBytes(6).toString('hex')}`;
  return {
    kid,
    kty: 'OKP',
    crv: 'Ed25519',
    alg: 'EdDSA',
    use: 'sig',
    x: pubJwk.x,
    publicKeyPem: pubPem,
    privateKeyPem: privPem,
    createdAt: new Date().toISOString(),
    status: 'active',
  };
}

function ensureSigningKeys(state) {
  if (!state.security) state.security = {};
  if (!Array.isArray(state.security.signingKeys) || state.security.signingKeys.length === 0) {
    state.security.signingKeys = [generateEd25519KeyRecord()];
  }
  if (!state.security.portalHmacSecret) {
    state.security.portalHmacSecret = crypto.randomBytes(32).toString('hex');
  }
  if (!Array.isArray(state.security.revokedPortalJtis)) {
    state.security.revokedPortalJtis = [];
  }
  return state.security;
}

function ensurePortalSecret(state) {
  return ensureSigningKeys(state).portalHmacSecret;
}

function getActiveSigningKey(state) {
  const sec = ensureSigningKeys(state);
  return sec.signingKeys.find((k) => k.status === 'active') || sec.signingKeys[0];
}

function getJwks(state) {
  const sec = ensureSigningKeys(state);
  return {
    keys: sec.signingKeys.map((k) => ({
      kid: k.kid,
      kty: k.kty,
      crv: k.crv,
      alg: k.alg,
      use: k.use,
      x: k.x,
      status: k.status,
      createdAt: k.createdAt,
    })),
  };
}

function rotateSigningKeys(state, actor = 'system') {
  const sec = ensureSigningKeys(state);
  for (const key of sec.signingKeys) {
    if (key.status === 'active') {
      key.status = 'previous';
      key.rotatedAt = new Date().toISOString();
    }
  }
  const fresh = generateEd25519KeyRecord();
  sec.signingKeys.unshift(fresh);
  if (sec.signingKeys.length > 4) {
    sec.signingKeys = sec.signingKeys.slice(0, 4);
  }
  appendAudit(state, {
    action: 'signing_key.rotated',
    actor,
    targetId: fresh.kid,
    details: { activeKid: fresh.kid, retainedKeys: sec.signingKeys.length },
  });
  return {
    activeKid: fresh.kid,
    keys: getJwks(state).keys,
  };
}

function signCertificate(state, prefix, payload) {
  const key = getActiveSigningKey(state);
  const header = { alg: 'EdDSA', typ: prefix, kid: key.kid };
  const envelope = {
    prefix,
    issuedAt: new Date().toISOString(),
    ...payload,
  };
  const h64 = base64UrlEncode(canonicalStringify(header));
  const p64 = base64UrlEncode(canonicalStringify(envelope));
  const signingInput = `${prefix}.${h64}.${p64}`;
  const sig = crypto.sign(null, Buffer.from(signingInput, 'utf8'), key.privateKeyPem);
  const s64 = base64UrlEncode(sig);
  return {
    token: `${signingInput}.${s64}`,
    prefix,
    kid: key.kid,
    issuedAt: envelope.issuedAt,
    payloadSha256: sha256Hex(envelope),
    payload: envelope,
  };
}

function verifyCertificateWithJwks(token, jwks, expectedPrefix = null) {
  if (typeof token !== 'string') {
    return { valid: false, reason: 'INVALID_TOKEN_TYPE' };
  }
  const parts = token.split('.');
  if (parts.length !== 4) {
    return { valid: false, reason: 'MALFORMED_CERTIFICATE_FORMAT' };
  }
  const [prefix, h64, p64, s64] = parts;
  if (expectedPrefix && prefix !== expectedPrefix) {
    return { valid: false, reason: `UNEXPECTED_PREFIX:${prefix}` };
  }
  let header;
  let payload;
  try {
    header = JSON.parse(base64UrlDecode(h64).toString('utf8'));
    payload = JSON.parse(base64UrlDecode(p64).toString('utf8'));
  } catch {
    return { valid: false, reason: 'INVALID_JSON_ENCODING' };
  }
  if (!header || header.alg !== 'EdDSA' || header.typ !== prefix) {
    return { valid: false, reason: 'HEADER_MISMATCH' };
  }
  const keys = jwks && Array.isArray(jwks.keys) ? jwks.keys : [];
  const keyRecord = keys.find((k) => k.kid === header.kid);
  if (!keyRecord) {
    return { valid: false, reason: 'UNKNOWN_KID' };
  }
  try {
    const pubKey = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: keyRecord.x },
      format: 'jwk',
    });
    const signingInput = `${prefix}.${h64}.${p64}`;
    const sigBuf = base64UrlDecode(s64);
    const ok = crypto.verify(null, Buffer.from(signingInput, 'utf8'), pubKey, sigBuf);
    if (!ok) {
      return { valid: false, reason: 'INVALID_SIGNATURE' };
    }
    return { valid: true, prefix, kid: header.kid, header, payload };
  } catch (err) {
    return { valid: false, reason: `VERIFY_ERROR:${err.message}` };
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
  const [, salt, expected] = parts;
  const derived = crypto.scryptSync(String(pin), salt, 32).toString('hex');
  return timingSafeEqualHex(derived, expected);
}

function issuePortalToken(state, claims, ttlSeconds = 3600) {
  const secret = ensurePortalSecret(state);
  const nowSec = Math.floor(Date.now() / 1000);
  const jti = `jti_${crypto.randomBytes(10).toString('hex')}`;
  const header = { alg: 'HS256', typ: 'WFCP1' };
  const payload = {
    ...claims,
    jti,
    iat: nowSec,
    exp: nowSec + ttlSeconds,
  };
  const h64 = base64UrlEncode(canonicalStringify(header));
  const p64 = base64UrlEncode(canonicalStringify(payload));
  const data = `WFCP1.${h64}.${p64}`;
  const sig = crypto.createHmac('sha256', secret).update(data).digest();
  return {
    token: `${data}.${base64UrlEncode(sig)}`,
    jti,
    expiresAt: new Date((nowSec + ttlSeconds) * 1000).toISOString(),
  };
}

function verifyPortalToken(state, token) {
  const sec = ensureSigningKeys(state);
  if (typeof token !== 'string' || !token) return { valid: false, code: 'PORTAL_TOKEN_MISSING' };
  const parts = token.split('.');
  if (parts.length !== 4 || parts[0] !== 'WFCP1') {
    return { valid: false, code: 'PORTAL_TOKEN_MALFORMED' };
  }
  const [, h64, p64, s64] = parts;
  const data = `WFCP1.${h64}.${p64}`;
  const expected = base64UrlEncode(crypto.createHmac('sha256', sec.portalHmacSecret).update(data).digest());
  if (!timingSafeEqualHex(expected, s64)) {
    return { valid: false, code: 'PORTAL_TOKEN_INVALID_SIGNATURE' };
  }
  let payload;
  try {
    payload = JSON.parse(base64UrlDecode(p64).toString('utf8'));
  } catch {
    return { valid: false, code: 'PORTAL_TOKEN_INVALID_PAYLOAD' };
  }
  if (sec.revokedPortalJtis.includes(payload.jti)) {
    return { valid: false, code: 'PORTAL_TOKEN_REVOKED' };
  }
  if (Math.floor(Date.now() / 1000) > Number(payload.exp || 0)) {
    return { valid: false, code: 'PORTAL_TOKEN_EXPIRED' };
  }
  return { valid: true, payload };
}

function appendAudit(state, entry) {
  if (!Array.isArray(state.auditLog)) state.auditLog = [];
  const prev = state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1] : null;
  const prevHash = prev ? prev.hash : '0'.repeat(64);
  const seq = state.auditLog.length + 1;
  const record = {
    seq,
    ts: new Date().toISOString(),
    action: String(entry.action || 'unknown'),
    actor: actorLabel(entry.actor),
    customerId: entry.customerId || null,
    targetId: entry.targetId || null,
    details: entry.details || {},
    prevHash,
  };
  record.hash = sha256Hex({
    seq: record.seq,
    ts: record.ts,
    action: record.action,
    actor: record.actor,
    customerId: record.customerId,
    targetId: record.targetId,
    details: record.details,
    prevHash: record.prevHash,
  });
  state.auditLog.push(record);
  return record;
}

function verifyAuditChain(auditLog) {
  if (!Array.isArray(auditLog)) {
    return { valid: false, count: 0, brokenAt: 0, reason: 'AUDIT_LOG_NOT_ARRAY' };
  }
  let expectedPrev = '0'.repeat(64);
  for (let i = 0; i < auditLog.length; i++) {
    const rec = auditLog[i];
    if (rec.seq !== i + 1 || rec.prevHash !== expectedPrev) {
      return { valid: false, count: auditLog.length, brokenAt: i + 1, reason: 'CHAIN_LINK_BROKEN' };
    }
    const recomputed = sha256Hex({
      seq: rec.seq,
      ts: rec.ts,
      action: rec.action,
      actor: rec.actor,
      customerId: rec.customerId,
      targetId: rec.targetId,
      details: rec.details,
      prevHash: rec.prevHash,
    });
    if (!timingSafeEqualHex(recomputed, rec.hash)) {
      return { valid: false, count: auditLog.length, brokenAt: i + 1, reason: 'HASH_TAMPER_DETECTED' };
    }
    expectedPrev = rec.hash;
  }
  return {
    valid: true,
    count: auditLog.length,
    headHash: expectedPrev,
  };
}

function isPrivateIpv4(ip) {
  const parts = ip.split('.').map((p) => Number(p));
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

function isPrivateIpv6(ip) {
  const clean = ip.toLowerCase().replace(/^\[|\]$/g, '');
  if (clean === '::1' || clean === '::' || clean.startsWith('fe80:') || clean.startsWith('fc') || clean.startsWith('fd')) {
    return true;
  }
  if (clean.startsWith('::ffff:')) {
    const tail = clean.slice(7);
    if (net.isIPv4(tail)) return isPrivateIpv4(tail);
    const hexMatch = tail.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (hexMatch) {
      const hi = parseInt(hexMatch[1], 16);
      const lo = parseInt(hexMatch[2], 16);
      const v4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
      return isPrivateIpv4(v4);
    }
    return true;
  }
  return false;
}

function validateOutboundUrl(rawUrl, options = {}) {
  const allowLocalhost = Boolean(options.allowLocalhost);
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
    return { allowed: false, code: 'SSRF_INVALID_URL', reason: 'Empty URL' };
  }
  const trimmed = rawUrl.trim();
  const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  if (!schemeMatch) {
    return { allowed: false, code: 'SSRF_INVALID_URL', reason: 'Missing URL scheme' };
  }
  const scheme = schemeMatch[1].toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') {
    return { allowed: false, code: 'SSRF_PROTOCOL_BLOCKED', reason: `Disallowed protocol: ${scheme}` };
  }
  const rawAuthMatch = trimmed.match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]+)/);
  if (rawAuthMatch) {
    const rawAuth = rawAuthMatch[1];
    if (rawAuth.includes('@')) {
      return { allowed: false, code: 'SSRF_CREDENTIALS_BLOCKED', reason: 'Embedded URL credentials forbidden' };
    }
    const rawHostOnly = rawAuth.replace(/:\d+$/, '').toLowerCase();
    if (/^(0x[0-9a-f]+|\d+)$/i.test(rawHostOnly) || /^0\d+\./.test(rawHostOnly)) {
      return { allowed: false, code: 'SSRF_OBFUSCATED_IP_BLOCKED', reason: 'Obfuscated IP blocked' };
    }
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { allowed: false, code: 'SSRF_INVALID_URL', reason: 'Malformed URL' };
  }
  if (parsed.username || parsed.password) {
    return { allowed: false, code: 'SSRF_CREDENTIALS_BLOCKED', reason: 'Embedded URL credentials forbidden' };
  }
  const host = parsed.hostname.toLowerCase();
  if (!host) {
    return { allowed: false, code: 'SSRF_INVALID_URL', reason: 'Missing hostname' };
  }
  const isLocalHostName =
    host === 'localhost' || host.endsWith('.localhost') || host === '127.0.0.1' || host === '[::1]' || host === '::1';
  if (isLocalHostName) {
    if (allowLocalhost) {
      return { allowed: true, url: parsed.toString() };
    }
    return { allowed: false, code: 'SSRF_PRIVATE_HOST_BLOCKED', reason: 'Localhost blocked' };
  }
  if (
    host === 'metadata.google.internal' ||
    host === 'metadata.goog' ||
    host.endsWith('.internal') ||
    host.endsWith('.local')
  ) {
    return { allowed: false, code: 'SSRF_METADATA_BLOCKED', reason: 'Internal/metadata domain blocked' };
  }
  if (/^(0x[0-9a-f]+|\d+)$/i.test(host) || /^0\d+\./.test(host)) {
    return { allowed: false, code: 'SSRF_OBFUSCATED_IP_BLOCKED', reason: 'Obfuscated IP blocked' };
  }
  const bareHost = host.replace(/^\[|\]$/g, '');
  const ipType = net.isIP(bareHost);
  if (ipType === 4 && isPrivateIpv4(bareHost)) {
    return { allowed: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: 'Private IPv4 blocked' };
  }
  if (ipType === 6 && isPrivateIpv6(bareHost)) {
    return { allowed: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: 'Private IPv6 blocked' };
  }
  return { allowed: true, url: parsed.toString() };
}

module.exports = {
  SERVICE_REGIONS,
  ROLE_PERMISSIONS,
  randomId,
  toBigIntCents,
  divRoundHalfUp,
  assertNoPrototypePollution,
  canonicalStringify,
  sha256Hex,
  base64UrlEncode,
  base64UrlDecode,
  timingSafeEqualHex,
  actorLabel,
  actorIdentity,
  hasPermission,
  resolveRegionForCountry,
  canAccessRegion,
  securityHeaders,
  ensureSigningKeys,
  ensurePortalSecret,
  getActiveSigningKey,
  getJwks,
  rotateSigningKeys,
  signCertificate,
  verifyCertificateWithJwks,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  appendAudit,
  verifyAuditChain,
  validateOutboundUrl,
};
