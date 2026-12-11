'use strict';

const crypto = require('crypto');
const net = require('net');

const KEY_PREFIX_TO_ROLE = Object.freeze({
  cf_adm_: 'admin',
  cf_sre_: 'sre_lead',
  cf_sec_: 'security_lead',
  cf_eng_: 'chaos_engineer',
  cf_aud_: 'auditor',
  cf_obs_: 'observer',
});

const ROLE_TO_PREFIX = Object.freeze(
  Object.fromEntries(Object.entries(KEY_PREFIX_TO_ROLE).map(([prefix, role]) => [role, prefix]))
);

const FORBIDDEN_OBJECT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const CLOUD_METADATA_HOSTS = new Set([
  '169.254.169.254',
  '169.254.170.2',
  'metadata.google.internal',
  'metadata.goog',
  'fd00:ec2::254',
]);

function randomId(prefix = '', bytes = 12) {
  const hex = crypto.randomBytes(bytes).toString('hex');
  if (!prefix) return hex;
  if (prefix.endsWith('_') || prefix.endsWith('-')) {
    return `${prefix}${hex}`;
  }
  return `${prefix}_${hex}`;
}

function sha256Hex(input) {
  const data = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return crypto.createHash('sha256').update(data).digest('hex');
}

function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') {
    return false;
  }
  const hashA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(b, 'utf8').digest();
  const digestsMatch = crypto.timingSafeEqual(hashA, hashB);
  return digestsMatch && Buffer.byteLength(a, 'utf8') === Buffer.byteLength(b, 'utf8');
}

function sanitizeObject(value, depth = 0) {
  if (depth > 32) {
    return null;
  }
  if (value === null || value === undefined) {
    return value;
  }
  if (typeof value !== 'object') {
    return value;
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeObject(item, depth + 1));
  }
  const clean = {};
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_OBJECT_KEYS.has(key)) {
      continue;
    }
    clean[key] = sanitizeObject(value[key], depth + 1);
  }
  return clean;
}

function canonicalJson(value) {
  if (value === null || value === undefined) {
    return 'null';
  }
  if (typeof value === 'boolean' || typeof value === 'number') {
    return JSON.stringify(value);
  }
  if (typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (value instanceof Date) {
    return JSON.stringify(value.toISOString());
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? 'null' : canonicalJson(item))).join(',')}]`;
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value)
      .filter((k) => !FORBIDDEN_OBJECT_KEYS.has(k) && value[k] !== undefined)
      .sort();
    const parts = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`);
    return `{${parts.join(',')}}`;
  }
  return 'null';
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function csvSafeCell(value) {
  let str = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  return `"${str.replace(/"/g, '""')}"`;
}

function normalizeSlug(input) {
  return String(input ?? '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/-{2,}/g, '-')
    .replace(/^-+|-+$/g, '');
}

function isValidSlug(slug) {
  return typeof slug === 'string' && /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/.test(slug);
}

function parseIsoTimestampMs(value) {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value;
  }
  if (typeof value !== 'string' || !value.trim()) {
    return null;
  }
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms : null;
}

function hashPin(pin, salt = null) {
  const normalizedPin = String(pin ?? '');
  const useSalt = salt || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(normalizedPin, useSalt, 32).toString('hex');
  return `${useSalt}:${derived}`;
}

function verifyPin(pin, storedHash) {
  if (typeof storedHash !== 'string' || !storedHash.includes(':')) {
    return false;
  }
  const [salt, expectedHex] = storedHash.split(':');
  if (!salt || !expectedHex) {
    return false;
  }
  const actualHex = crypto.scryptSync(String(pin ?? ''), salt, 32).toString('hex');
  return timingSafeEqualStr(actualHex, expectedHex);
}

function generateApiKey(role) {
  const prefix = ROLE_TO_PREFIX[role];
  if (!prefix) {
    const err = new Error(`Unsupported API key role: ${role}`);
    err.status = 400;
    err.code = 'INVALID_ROLE';
    err.error = err.message;
    throw err;
  }
  return `${prefix}${crypto.randomBytes(24).toString('hex')}`;
}

function b64urlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return buf.toString('base64url');
}

function b64urlDecodeJson(segment) {
  const raw = Buffer.from(String(segment), 'base64url').toString('utf8');
  return sanitizeObject(JSON.parse(raw));
}

function signToken(payload, secret, opts = {}) {
  if (!secret || typeof secret !== 'string') {
    throw new Error('Signing secret is required');
  }
  const nowSec = Math.floor((opts.nowMs || Date.now()) / 1000);
  const typ = opts.typ || 'CFEP1';
  const header = { alg: 'HS256', typ };
  const body = sanitizeObject({ ...(payload || {}) });
  if (body.iat === undefined) {
    body.iat = nowSec;
  }
  if (body.jti === undefined) {
    body.jti = randomId('jti', 10);
  }
  const ttl = opts.ttlSeconds ?? opts.expiresInSeconds;
  if (body.exp === undefined && ttl !== undefined) {
    body.exp = nowSec + Math.max(1, Number(ttl));
  }

  const h = b64urlEncode(canonicalJson(header));
  const p = b64urlEncode(canonicalJson(body));
  const sig = crypto
    .createHmac('sha256', secret)
    .update(`${h}.${p}`, 'utf8')
    .digest('base64url');
  return `${h}.${p}.${sig}`;
}

function verifyToken(token, secret, opts = {}) {
  if (typeof token !== 'string' || typeof secret !== 'string' || !secret) {
    return { valid: false, code: 'INVALID_TOKEN', error: 'Token or secret is missing' };
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    return { valid: false, code: 'MALFORMED_TOKEN', error: 'Token must have 3 segments' };
  }
  const [h, p, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', secret)
    .update(`${h}.${p}`, 'utf8')
    .digest('base64url');
  if (!timingSafeEqualStr(sig, expectedSig)) {
    return { valid: false, code: 'INVALID_SIGNATURE', error: 'Token signature mismatch' };
  }

  let header;
  let payload;
  try {
    header = b64urlDecodeJson(h);
    payload = b64urlDecodeJson(p);
  } catch {
    return { valid: false, code: 'MALFORMED_TOKEN', error: 'Unable to parse token segments' };
  }

  if (opts.expectedTyp && header.typ !== opts.expectedTyp) {
    return { valid: false, code: 'INVALID_TOKEN_TYP', error: `Expected typ ${opts.expectedTyp}` };
  }

  const nowSec = Math.floor((opts.nowMs || Date.now()) / 1000);
  if (payload.exp !== undefined && Number(payload.exp) <= nowSec) {
    return { valid: false, code: 'TOKEN_EXPIRED', error: 'Token has expired' };
  }

  if (opts.revokedJtis) {
    const revoked =
      opts.revokedJtis instanceof Set
        ? opts.revokedJtis.has(payload.jti)
        : Array.isArray(opts.revokedJtis) &&
          opts.revokedJtis.some((entry) =>
            typeof entry === 'string' ? entry === payload.jti : entry && entry.jti === payload.jti
          );
    if (revoked) {
      return { valid: false, code: 'TOKEN_REVOKED', error: 'Token JTI has been revoked' };
    }
  }

  return { valid: true, header, payload };
}

function generateEd25519KeyPair(kid = null) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const keyId = kid || randomId('cfk_', 8);
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const exportedJwk = publicKey.export({ format: 'jwk' });
  const publicJwk = {
    kty: exportedJwk.kty,
    crv: exportedJwk.crv,
    x: exportedJwk.x,
    kid: keyId,
    use: 'sig',
    alg: 'EdDSA',
  };

  return {
    kid: keyId,
    alg: 'EdDSA',
    kty: 'OKP',
    crv: 'Ed25519',
    publicKeyPem,
    privateKeyPem,
    publicJwk,
    createdAt: new Date().toISOString(),
  };
}

function signEd25519Certificate(arg1, arg2, arg3, arg4 = {}) {
  let typ;
  let claims;
  let signingKey;
  let opts;

  if (arg1 && typeof arg1 === 'object' && !Array.isArray(arg1)) {
    typ = arg1.typ;
    claims = arg1.claims || {};
    signingKey = arg1.signingKey;
    opts = arg1;
  } else {
    typ = arg1;
    claims = arg2 || {};
    signingKey = arg3;
    opts = arg4 || {};
  }

  if (!signingKey || !signingKey.privateKeyPem || !signingKey.kid) {
    throw new Error('Valid Ed25519 signingKey is required');
  }

  const certTyp = String(typ || 'CFGD1');
  const nowMs = opts.nowMs || Date.now();
  const issuedAt = new Date(nowMs).toISOString();
  const certId = opts.certId || claims.certId || randomId('cert', 10);

  const header = {
    alg: 'EdDSA',
    typ: certTyp,
    kid: signingKey.kid,
  };

  const payload = sanitizeObject({
    certId,
    typ: certTyp,
    iss: 'chaosforge',
    iat: Math.floor(nowMs / 1000),
    issuedAt,
    ...(opts.expiresAt ? { expiresAt: opts.expiresAt } : {}),
    ...claims,
  });

  const h = b64urlEncode(canonicalJson(header));
  const p = b64urlEncode(canonicalJson(payload));
  const signingInput = `${h}.${p}`;
  const sigBuf = crypto.sign(null, Buffer.from(signingInput, 'utf8'), signingKey.privateKeyPem);
  const sig = sigBuf.toString('base64url');
  const token = `${signingInput}.${sig}`;

  return {
    certId,
    typ: certTyp,
    kid: signingKey.kid,
    issuedAt,
    payload,
    token,
    sha256: sha256Hex(token),
  };
}

function resolvePublicKeyForKid(keysOrJwks, kid) {
  if (!keysOrJwks) return null;

  if (typeof keysOrJwks === 'string') {
    return crypto.createPublicKey(keysOrJwks);
  }

  let candidates = [];
  if (Array.isArray(keysOrJwks)) {
    candidates = keysOrJwks;
  } else if (Array.isArray(keysOrJwks.keys)) {
    candidates = keysOrJwks.keys;
  } else if (typeof keysOrJwks === 'object') {
    candidates = [keysOrJwks];
  }

  const matched =
    candidates.find((k) => k && (k.kid === kid || (k.publicJwk && k.publicJwk.kid === kid))) ||
    (candidates.length === 1 && !kid ? candidates[0] : null);

  if (!matched) {
    return null;
  }
  if (matched.publicKeyPem) {
    return crypto.createPublicKey(matched.publicKeyPem);
  }
  if (matched.publicJwk) {
    return crypto.createPublicKey({ key: matched.publicJwk, format: 'jwk' });
  }
  if (matched.kty === 'OKP' && matched.crv === 'Ed25519' && matched.x) {
    return crypto.createPublicKey({
      key: { kty: matched.kty, crv: matched.crv, x: matched.x },
      format: 'jwk',
    });
  }
  return null;
}

function verifyEd25519Certificate(token, keysOrJwks, opts = {}) {
  if (typeof token !== 'string' || !token.trim()) {
    return { valid: false, code: 'INVALID_CERTIFICATE', error: 'Certificate token is missing' };
  }
  const parts = token.trim().split('.');
  if (parts.length !== 3) {
    return { valid: false, code: 'MALFORMED_CERTIFICATE', error: 'Certificate must have 3 segments' };
  }

  const [h, p, sig] = parts;
  let header;
  let payload;
  try {
    header = b64urlDecodeJson(h);
    payload = b64urlDecodeJson(p);
  } catch {
    return { valid: false, code: 'MALFORMED_CERTIFICATE', error: 'Failed to decode certificate JSON' };
  }

  if (header.alg !== 'EdDSA') {
    return { valid: false, code: 'UNSUPPORTED_ALG', error: `Unsupported algorithm: ${header.alg}` };
  }

  if (opts.expectedTyp && header.typ !== opts.expectedTyp) {
    return {
      valid: false,
      code: 'INVALID_CERT_TYP',
      error: `Expected certificate typ ${opts.expectedTyp}, got ${header.typ}`,
    };
  }

  let publicKey;
  try {
    publicKey = resolvePublicKeyForKid(keysOrJwks, header.kid);
  } catch {
    return { valid: false, code: 'INVALID_SIGNING_KEY', error: 'Unable to load verification key' };
  }

  if (!publicKey) {
    return {
      valid: false,
      code: 'UNKNOWN_KID',
      error: `No verification key found for kid ${header.kid}`,
    };
  }

  const sigBuf = Buffer.from(sig, 'base64url');
  const verified = crypto.verify(null, Buffer.from(`${h}.${p}`, 'utf8'), publicKey, sigBuf);
  if (!verified) {
    return { valid: false, code: 'INVALID_SIGNATURE', error: 'Ed25519 signature verification failed' };
  }

  if (payload.expiresAt && opts.checkExpiry !== false) {
    const expMs = parseIsoTimestampMs(payload.expiresAt);
    const nowMs = opts.nowMs || Date.now();
    if (expMs !== null && expMs <= nowMs) {
      return { valid: false, code: 'CERTIFICATE_EXPIRED', error: 'Certificate has expired' };
    }
  }

  return {
    valid: true,
    header,
    payload,
    kid: header.kid,
    typ: header.typ,
    certId: payload.certId || null,
  };
}

function buildJwks(signingKeys) {
  const list = Array.isArray(signingKeys)
    ? signingKeys
    : signingKeys && Array.isArray(signingKeys.keys)
      ? signingKeys.keys
      : [];

  const keys = list
    .filter(Boolean)
    .map((entry) => {
      if (entry.publicJwk) {
        return {
          kty: entry.publicJwk.kty || 'OKP',
          crv: entry.publicJwk.crv || 'Ed25519',
          x: entry.publicJwk.x,
          kid: entry.kid || entry.publicJwk.kid,
          use: 'sig',
          alg: 'EdDSA',
        };
      }
      if (entry.publicKeyPem) {
        const jwk = crypto.createPublicKey(entry.publicKeyPem).export({ format: 'jwk' });
        return {
          kty: jwk.kty,
          crv: jwk.crv,
          x: jwk.x,
          kid: entry.kid,
          use: 'sig',
          alg: 'EdDSA',
        };
      }
      return {
        kty: entry.kty || 'OKP',
        crv: entry.crv || 'Ed25519',
        x: entry.x,
        kid: entry.kid,
        use: 'sig',
        alg: 'EdDSA',
      };
    });

  return { keys };
}

function expandIpv6(rawIp) {
  let addr = String(rawIp || '').trim().toLowerCase();
  if (addr.startsWith('[') && addr.endsWith(']')) {
    addr = addr.slice(1, -1);
  }
  const zoneIdx = addr.indexOf('%');
  if (zoneIdx !== -1) {
    addr = addr.slice(0, zoneIdx);
  }
  if (!net.isIPv6(addr)) {
    return null;
  }

  // Handle trailing dotted IPv4 segment (e.g. ::ffff:169.254.169.254)
  const lastColon = addr.lastIndexOf(':');
  const tail = addr.slice(lastColon + 1);
  if (tail.includes('.') && net.isIPv4(tail)) {
    const octets = tail.split('.').map(Number);
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = addr.split('::');
  if (halves.length > 2) {
    return null;
  }
  let groups;
  if (halves.length === 2) {
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves[1] ? halves[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 0) return null;
    groups = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    groups = addr.split(':');
  }
  if (groups.length !== 8) {
    return null;
  }
  return groups.map((g) => parseInt(g || '0', 16));
}

function decodeIpv4MappedIpv6(host) {
  const groups = expandIpv6(host);
  if (!groups) {
    return null;
  }
  // Standard IPv4-mapped IPv6 (::ffff:0:0/96)
  const isV4Mapped =
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff;

  // IPv4-compatible deprecated (::a.b.c.d) excluding :: and ::1
  const isV4Compat =
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0 &&
    (groups[6] !== 0 || groups[7] > 1);

  // Well-known NAT64 prefix (64:ff9b::/96)
  const isNat64 =
    groups[0] === 0x0064 &&
    groups[1] === 0xff9b &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0;

  if (!isV4Mapped && !isV4Compat && !isNat64) {
    return null;
  }

  const a = (groups[6] >> 8) & 0xff;
  const b = groups[6] & 0xff;
  const c = (groups[7] >> 8) & 0xff;
  const d = groups[7] & 0xff;
  return `${a}.${b}.${c}.${d}`;
}

function isIpv4PrivateOrReserved(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // 192.0.0.0/24, 192.0.2.0/24
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24
  if (a >= 224) return true; // multicast & reserved
  return false;
}

function isPrivateOrReservedIp(ip) {
  if (typeof ip !== 'string' || !ip.trim()) {
    return true;
  }
  let addr = ip.trim().toLowerCase();
  if (addr.startsWith('[') && addr.endsWith(']')) {
    addr = addr.slice(1, -1);
  }
  const zoneIdx = addr.indexOf('%');
  if (zoneIdx !== -1) {
    addr = addr.slice(0, zoneIdx);
  }

  if (net.isIPv4(addr)) {
    return isIpv4PrivateOrReserved(addr);
  }

  const mappedV4 = decodeIpv4MappedIpv6(addr);
  if (mappedV4) {
    return isIpv4PrivateOrReserved(mappedV4);
  }

  const groups = expandIpv6(addr);
  if (!groups) {
    return false;
  }

  const isAllZero = groups.every((g) => g === 0);
  const isLoopback = groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1;
  if (isAllZero || isLoopback) return true;

  // fc00::/7 Unique Local Address (includes fd00:ec2::254)
  if ((groups[0] & 0xfe00) === 0xfc00) return true;
  // fe80::/10 Link-Local
  if ((groups[0] & 0xffc0) === 0xfe80) return true;
  // ff00::/8 Multicast
  if ((groups[0] & 0xff00) === 0xff00) return true;
  // 2001:db8::/32 Documentation
  if (groups[0] === 0x2001 && groups[1] === 0x0db8) return true;

  return false;
}

function isAwsIpv6Metadata(host) {
  const groups = expandIpv6(host);
  if (!groups) return false;
  return (
    groups[0] === 0xfd00 &&
    groups[1] === 0x0ec2 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0 &&
    groups[6] === 0 &&
    groups[7] === 0x0254
  );
}

function isObfuscatedNumericHost(rawHost) {
  if (!rawHost || rawHost.startsWith('[')) {
    return false;
  }
  const host = rawHost.toLowerCase();
  // Pure decimal integer (e.g. 2130706433, 2852039166) or hex integer (0x7f000001)
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(host)) {
    return true;
  }
  // Dotted numeric host (2, 3, or 4 parts) containing hex, octal leading zero, or < 4 parts
  if (/^(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+)){1,3}$/i.test(host)) {
    const parts = host.split('.');
    if (parts.length !== 4) {
      return true;
    }
    for (const part of parts) {
      if (part.startsWith('0x')) return true;
      if (part.length > 1 && part.startsWith('0')) return true;
    }
  }
  return false;
}

function validateOutboundUrl(rawUrl, opts = {}) {
  const allowLocalTestWebhooks = Boolean(opts.allowLocalTestWebhooks);
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return { valid: false, code: 'SSRF_INVALID_URL', error: 'Outbound URL must be a non-empty string' };
  }

  const trimmed = rawUrl.trim();
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, code: 'SSRF_INVALID_URL', error: 'Malformed outbound URL' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      valid: false,
      code: 'SSRF_PROTOCOL_BLOCKED',
      error: `Protocol ${parsed.protocol} is not permitted for outbound webhooks`,
    };
  }

  if (parsed.username || parsed.password) {
    return {
      valid: false,
      code: 'SSRF_CREDENTIALS_BLOCKED',
      error: 'Embedded URL credentials are not permitted',
    };
  }

  // Extract raw host before WHATWG URL normalization turns decimal/hex/octal into dotted-quad
  const rawMatch = trimmed.match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/(?:[^@/?#]*@)?(\[[^\]]+\]|[^:/?#]+)/);
  const rawHost = rawMatch ? rawMatch[1] : parsed.hostname;
  if (isObfuscatedNumericHost(rawHost)) {
    return {
      valid: false,
      code: 'SSRF_NUMERIC_HOST_BLOCKED',
      error: `Obfuscated numeric/hex/octal host "${rawHost}" is blocked`,
    };
  }

  const hostname = parsed.hostname.toLowerCase();
  const bareHost =
    hostname.startsWith('[') && hostname.endsWith(']') ? hostname.slice(1, -1) : hostname;
  const mappedV4 = decodeIpv4MappedIpv6(bareHost);

  if (
    CLOUD_METADATA_HOSTS.has(bareHost) ||
    (mappedV4 && CLOUD_METADATA_HOSTS.has(mappedV4)) ||
    isAwsIpv6Metadata(bareHost)
  ) {
    return {
      valid: false,
      code: 'SSRF_METADATA_BLOCKED',
      error: `Cloud metadata host "${bareHost}" is strictly blocked`,
    };
  }

  const isLocalName =
    bareHost === 'localhost' ||
    bareHost.endsWith('.localhost') ||
    bareHost.endsWith('.local') ||
    bareHost.endsWith('.internal');

  if (isLocalName || isPrivateOrReservedIp(bareHost)) {
    if (!allowLocalTestWebhooks) {
      return {
        valid: false,
        code: 'SSRF_PRIVATE_HOST_BLOCKED',
        error: `Private or loopback host "${bareHost}" is blocked`,
      };
    }
  }

  return {
    valid: true,
    url: parsed.toString(),
    hostname: bareHost,
  };
}

module.exports = {
  KEY_PREFIX_TO_ROLE,
  ROLE_TO_PREFIX,
  randomId,
  sha256Hex,
  timingSafeEqualStr,
  sanitizeObject,
  canonicalJson,
  escapeHtml,
  csvSafeCell,
  normalizeSlug,
  isValidSlug,
  parseIsoTimestampMs,
  hashPin,
  verifyPin,
  generateApiKey,
  signToken,
  verifyToken,
  generateEd25519KeyPair,
  signEd25519Certificate,
  verifyEd25519Certificate,
  buildJwks,
  decodeIpv4MappedIpv6,
  isPrivateOrReservedIp,
  validateOutboundUrl,
};
