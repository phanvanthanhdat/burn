'use strict';

const crypto = require('node:crypto');
const net = require('node:net');

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const KEY_PREFIX_TO_ROLE = {
  sf_adm_: 'admin',
  sf_arc_: 'api_architect',
  sf_eng_: 'service_engineer',
  sf_rel_: 'release_manager',
  sf_aud_: 'auditor',
  sf_obs_: 'observer'
};

const ROLE_TO_PREFIX = {
  admin: 'sf_adm_',
  api_architect: 'sf_arc_',
  service_engineer: 'sf_eng_',
  release_manager: 'sf_rel_',
  auditor: 'sf_aud_',
  observer: 'sf_obs_'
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
  if (depth > 25) return null;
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

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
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

function normalizeSlug(raw) {
  if (!raw || typeof raw !== 'string') return '';
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);
}

function isValidSlug(slug) {
  return /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/.test(String(slug || ''));
}

/**
 * SemVer 2.0 parser & comparator for API contract versions (accepts optional leading "v").
 */
function parseSemver(raw) {
  const cleaned = String(raw || '').trim().replace(/^v/i, '');
  const m = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$/.exec(cleaned);
  if (!m) return null;
  return {
    raw: cleaned,
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    prerelease: m[4] || null,
    build: m[5] || null
  };
}

function compareSemver(aStr, bStr) {
  const a = parseSemver(aStr);
  const b = parseSemver(bStr);
  if (!a || !b) return String(aStr || '').localeCompare(String(bStr || ''));
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;
  if (a.prerelease && !b.prerelease) return -1;
  if (!a.prerelease && b.prerelease) return 1;
  if (a.prerelease && b.prerelease) return a.prerelease.localeCompare(b.prerelease);
  return 0;
}

function isMajorBump(baseVersion, targetVersion) {
  const a = parseSemver(baseVersion);
  const b = parseSemver(targetVersion);
  if (!a || !b) return false;
  return b.major > a.major;
}

/**
 * Exact UTC calendar date helpers (YYYY-MM-DD).
 */
function parseIsoDateUtc(dateStr) {
  if (!dateStr) return null;
  const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(String(dateStr).trim());
  if (!m) {
    const dt = new Date(dateStr);
    if (Number.isNaN(dt.getTime())) return null;
    return Date.UTC(dt.getUTCFullYear(), dt.getUTCMonth(), dt.getUTCDate());
  }
  return Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]));
}

function formatUtcDate(ms) {
  const dt = new Date(ms);
  const y = dt.getUTCFullYear();
  const m = String(dt.getUTCMonth() + 1).padStart(2, '0');
  const d = String(dt.getUTCDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function addDaysUtc(dateStr, deltaDays) {
  const baseMs = parseIsoDateUtc(dateStr);
  if (baseMs === null) return null;
  const ms = baseMs + Math.trunc(Number(deltaDays) || 0) * 86_400_000;
  return formatUtcDate(ms);
}

function diffDaysUtc(fromDateStr, toDateStr) {
  const a = parseIsoDateUtc(fromDateStr);
  const b = parseIsoDateUtc(toDateStr);
  if (a === null || b === null) return null;
  return Math.round((b - a) / 86_400_000);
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

function generateApiKey(role = 'service_engineer') {
  const prefix = ROLE_TO_PREFIX[role] || 'sf_eng_';
  const raw = `${prefix}${crypto.randomBytes(20).toString('hex')}`;
  return {
    raw,
    prefix: raw.slice(0, 15),
    hash: sha256Hex(raw),
    role: KEY_PREFIX_TO_ROLE[prefix] || role
  };
}

function signToken(payload, secret, ttlSeconds = 86400 * 30, typ = 'SFPP1') {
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
    return { valid: false, code: 'TOKEN_MALFORMED', error: 'Malformed token structure' };
  }
  const [headerB64, payloadB64, sig] = parts;
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, code: 'TOKEN_DECODE_FAILED', error: 'Failed to decode token' };
  }
  if (!header || header.alg !== 'HS256') {
    return { valid: false, code: 'TOKEN_ALG_INVALID', error: 'Unsupported token algorithm' };
  }
  if (expectedTyp && header.typ !== expectedTyp) {
    return { valid: false, code: 'TOKEN_TYP_MISMATCH', error: `Expected token type ${expectedTyp}` };
  }
  const expectedSig = crypto
    .createHmac('sha256', secret)
    .update(`${headerB64}.${payloadB64}`)
    .digest('base64url');
  if (!timingSafeEqualStr(sig, expectedSig)) {
    return { valid: false, code: 'TOKEN_SIG_INVALID', error: 'Invalid token signature' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (payload.exp && nowSec > Number(payload.exp)) {
    return { valid: false, code: 'TOKEN_EXPIRED', error: 'Token has expired' };
  }
  if (payload.jti && Array.isArray(revokedJtis) && revokedJtis.includes(payload.jti)) {
    return { valid: false, code: 'TOKEN_REVOKED', error: 'Token has been revoked' };
  }
  return { valid: true, header, payload };
}

function generateEd25519KeyPair(kid = null) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicJwk = publicKey.export({ format: 'jwk' });
  const keyId = kid || `sfk_${crypto.randomBytes(6).toString('hex')}`;
  return {
    kid: keyId,
    alg: 'EdDSA',
    crv: 'Ed25519',
    kty: 'OKP',
    use: 'sig',
    x: publicJwk.x,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    createdAt: new Date().toISOString()
  };
}

function signEd25519Certificate(certType, claims, signingKey) {
  const header = {
    alg: 'EdDSA',
    typ: certType,
    kid: signingKey.kid
  };
  const payload = {
    certId: claims.certId || randomId(certType.toLowerCase()),
    certType,
    issuedAt: new Date().toISOString(),
    ...claims
  };
  const headerB64 = Buffer.from(canonicalJson(header)).toString('base64url');
  const payloadB64 = Buffer.from(canonicalJson(payload)).toString('base64url');
  const signingInput = `${headerB64}.${payloadB64}`;
  const signature = crypto
    .sign(null, Buffer.from(signingInput, 'utf8'), signingKey.privateKeyPem)
    .toString('base64url');
  return {
    certId: payload.certId,
    certType,
    kid: signingKey.kid,
    issuedAt: payload.issuedAt,
    token: `${signingInput}.${signature}`,
    payload,
    payloadSha256: sha256Hex(canonicalJson(payload))
  };
}

function verifyEd25519Certificate(token, jwksOrKey, expectedType = null) {
  if (!token || typeof token !== 'string') {
    return { valid: false, code: 'CERT_MISSING', error: 'Missing certificate token' };
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    return { valid: false, code: 'CERT_MALFORMED', error: 'Malformed certificate structure' };
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, code: 'CERT_DECODE_FAILED', error: 'Failed to decode certificate' };
  }
  if (!header || header.alg !== 'EdDSA') {
    return { valid: false, code: 'CERT_ALG_INVALID', error: 'Expected EdDSA algorithm' };
  }
  if (expectedType && header.typ !== expectedType) {
    return { valid: false, code: 'CERT_TYPE_MISMATCH', error: `Expected ${expectedType}, got ${header.typ}` };
  }

  let keyObj = null;
  if (typeof jwksOrKey === 'string') {
    keyObj = crypto.createPublicKey(jwksOrKey);
  } else if (jwksOrKey && Array.isArray(jwksOrKey.keys)) {
    const match = jwksOrKey.keys.find((k) => k.kid === header.kid);
    if (!match) {
      return { valid: false, code: 'CERT_KID_UNKNOWN', error: `Signing key ${header.kid} not found in JWKS` };
    }
    keyObj = crypto.createPublicKey({
      key: { kty: match.kty || 'OKP', crv: match.crv || 'Ed25519', x: match.x },
      format: 'jwk'
    });
  } else if (jwksOrKey && jwksOrKey.publicKeyPem) {
    keyObj = crypto.createPublicKey(jwksOrKey.publicKeyPem);
  } else if (jwksOrKey && jwksOrKey.x) {
    keyObj = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: jwksOrKey.x },
      format: 'jwk'
    });
  }

  if (!keyObj) {
    return { valid: false, code: 'CERT_KEY_MISSING', error: 'No public key provided for verification' };
  }

  let verified = false;
  try {
    verified = crypto.verify(
      null,
      Buffer.from(`${headerB64}.${payloadB64}`, 'utf8'),
      keyObj,
      Buffer.from(sigB64, 'base64url')
    );
  } catch {
    verified = false;
  }

  if (!verified) {
    return { valid: false, code: 'CERT_SIG_INVALID', error: 'Ed25519 signature verification failed' };
  }
  return { valid: true, header, payload, kid: header.kid, certType: header.typ };
}

function buildJwks(signingKeys = []) {
  return {
    keys: signingKeys.map((k) => ({
      kid: k.kid,
      kty: 'OKP',
      crv: 'Ed25519',
      alg: 'EdDSA',
      use: 'sig',
      x: k.x
    }))
  };
}

function decodeIpv4MappedIpv6(cleaned) {
  if (!cleaned.startsWith('::ffff:')) return null;
  const suffix = cleaned.slice(7);
  if (net.isIP(suffix) === 4) return suffix;
  const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(suffix);
  if (!hexMatch) return null;
  const hi = parseInt(hexMatch[1], 16);
  const lo = parseInt(hexMatch[2], 16);
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

function isPrivateOrReservedIp(ip) {
  if (!ip) return true;
  const cleaned = String(ip).trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (
    cleaned === 'localhost' ||
    cleaned.endsWith('.localhost') ||
    cleaned.endsWith('.local') ||
    cleaned.endsWith('.internal')
  ) {
    return true;
  }
  const mappedV4 = decodeIpv4MappedIpv6(cleaned);
  if (mappedV4) {
    return isPrivateOrReservedIp(mappedV4);
  }
  const ipVer = net.isIP(cleaned);
  if (ipVer === 4) {
    const parts = cleaned.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (ipVer === 6) {
    if (cleaned === '::' || cleaned === '::1') return true;
    if (cleaned.startsWith('fc') || cleaned.startsWith('fd')) return true;
    if (cleaned.startsWith('fe8') || cleaned.startsWith('fe9') || cleaned.startsWith('fea') || cleaned.startsWith('feb')) {
      return true;
    }
    if (cleaned.startsWith('ff')) return true;
    return false;
  }
  return false;
}

function validateOutboundUrl(rawUrl, { allowLocalTestWebhooks = false } = {}) {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return { valid: false, code: 'SSRF_URL_MISSING', error: 'Webhook URL is required' };
  }
  const trimmed = rawUrl.trim();
  const authorityMatch = /^[a-z][a-z0-9+.-]*:\/\/(?:[^/@]*@)?(\[[^\]]+\]|[^/:?#]+)/i.exec(trimmed);
  const rawHost = authorityMatch ? authorityMatch[1].toLowerCase() : '';
  if (rawHost && (/^(0x[0-9a-f]+|\d+)$/i.test(rawHost) || /^0[0-7]+\./.test(rawHost))) {
    return { valid: false, code: 'SSRF_NUMERIC_HOST_BLOCKED', error: 'Obfuscated numeric/octal/hex IP hostnames are forbidden' };
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, code: 'SSRF_URL_INVALID', error: 'Malformed webhook URL' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { valid: false, code: 'SSRF_PROTOCOL_BLOCKED', error: 'Only http:// and https:// URLs are permitted' };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, code: 'SSRF_CREDENTIALS_BLOCKED', error: 'Embedded URL credentials are forbidden' };
  }
  const host = parsed.hostname.toLowerCase();
  if (!host) {
    return { valid: false, code: 'SSRF_HOST_EMPTY', error: 'Hostname is required' };
  }
  const strippedHost = host.replace(/^\[|\]$/g, '');
  const mappedHost = decodeIpv4MappedIpv6(strippedHost) || strippedHost;
  if (
    mappedHost === 'metadata.google.internal' ||
    mappedHost === '169.254.169.254' ||
    mappedHost === '169.254.170.2' ||
    strippedHost === 'fd00:ec2::254'
  ) {
    return { valid: false, code: 'SSRF_METADATA_BLOCKED', error: 'Cloud metadata endpoints are strictly blocked' };
  }
  if (!allowLocalTestWebhooks && isPrivateOrReservedIp(host)) {
    return { valid: false, code: 'SSRF_PRIVATE_HOST_BLOCKED', error: `Private/loopback host "${host}" is blocked by SSRF policy` };
  }
  return { valid: true, url: parsed.toString(), hostname: host };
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
  parseSemver,
  compareSemver,
  isMajorBump,
  parseIsoDateUtc,
  formatUtcDate,
  addDaysUtc,
  diffDaysUtc,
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
  validateOutboundUrl
};
