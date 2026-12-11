'use strict';

const crypto = require('crypto');
const net = require('net');

const ROLES = Object.freeze([
  'admin',
  'cfo',
  'procurement',
  'approver',
  'erp_runtime',
  'observer',
]);

const ROLE_PREFIX = Object.freeze({
  admin: 'af_adm_',
  cfo: 'af_cfo_',
  procurement: 'af_prc_',
  approver: 'af_apr_',
  erp_runtime: 'af_erp_',
  observer: 'af_obs_',
});

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function randomId(prefix = 'id', bytes = 8) {
  return `${prefix}_${crypto.randomBytes(bytes).toString('hex')}`;
}

function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input)).digest('hex');
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(',')}]`;
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined && !FORBIDDEN_KEYS.has(k))
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

function sanitizeObject(input, depth = 0) {
  if (depth > 25 || input === null || typeof input !== 'object') {
    return input;
  }
  if (Array.isArray(input)) {
    return input.map((item) => sanitizeObject(item, depth + 1));
  }
  const out = {};
  for (const [key, val] of Object.entries(input)) {
    if (FORBIDDEN_KEYS.has(key)) continue;
    out[key] = sanitizeObject(val, depth + 1);
  }
  return out;
}

function normalizeSlug(raw) {
  return String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-_]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '');
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escapeCsvCell(value) {
  let str = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function buildBomCsv(headers, rows) {
  const lines = [headers.map(escapeCsvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(escapeCsvCell).join(','));
  }
  const bom = Buffer.from([0xef, 0xbb, 0xbf]);
  return Buffer.concat([bom, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function safeTimingEqual(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

// --- Secret Scrubbing (zero-ReDoS bounded patterns) ---
const SECRET_PATTERNS = [
  { name: 'aws_access_key', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'stripe_secret', regex: /\bsk_(?:live|test)_[0-9a-zA-Z_]{16,99}\b/g },
  { name: 'github_pat', regex: /\bgh[pousr]_[0-9a-zA-Z]{20,80}\b/g },
  { name: 'slack_token', regex: /\bxox[baprs]-[0-9a-zA-Z-]{12,80}\b/g },
  { name: 'bearer_jwt', regex: /\bBearer\s+[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b/gi },
  { name: 'db_uri_creds', regex: /\b(?:postgres|postgresql|mysql|mongodb|redis):\/\/[^:\s/@]+:[^@\s]+@[^\s]+/gi },
  { name: 'private_key_pem', regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{10,4000}?-----END [A-Z ]*PRIVATE KEY-----/g },
];

function scrubSecretsDeep(value) {
  let redactedCount = 0;
  const matchedTypes = new Set();

  function walk(node, depth = 0) {
    if (depth > 20 || node === null || node === undefined) return node;
    if (typeof node === 'string') {
      let current = node;
      for (const pat of SECRET_PATTERNS) {
        pat.regex.lastIndex = 0;
        if (pat.regex.test(current)) {
          matchedTypes.add(pat.name);
          pat.regex.lastIndex = 0;
          current = current.replace(pat.regex, () => {
            redactedCount += 1;
            return `[REDACTED:${pat.name}]`;
          });
        }
      }
      return current;
    }
    if (Array.isArray(node)) {
      return node.map((item) => walk(item, depth + 1));
    }
    if (typeof node === 'object') {
      const out = {};
      for (const [k, v] of Object.entries(node)) {
        if (FORBIDDEN_KEYS.has(k)) continue;
        out[k] = walk(v, depth + 1);
      }
      return out;
    }
    return node;
  }

  return {
    value: walk(value),
    redactedCount,
    matchedTypes: Array.from(matchedTypes),
  };
}

// --- Ed25519 Dual-Key Signing & JWKS ---
function generateSigningKeyPair(kid = randomId('afkey', 6)) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicJwk = publicKey.export({ format: 'jwk' });
  return {
    kid,
    alg: 'EdDSA',
    createdAt: new Date().toISOString(),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    jwk: {
      kty: publicJwk.kty,
      crv: publicJwk.crv,
      x: publicJwk.x,
      kid,
      use: 'sig',
      alg: 'EdDSA',
    },
  };
}

function exportPublicJwks(signingKeys) {
  const keys = [];
  if (signingKeys.active?.jwk) keys.push({ ...signingKeys.active.jwk, status: 'active' });
  if (signingKeys.previous?.jwk) keys.push({ ...signingKeys.previous.jwk, status: 'previous' });
  return { keys };
}

function signEd25519Certificate(certType, payload, signingKey) {
  const issuedAt = new Date().toISOString();
  const body = {
    certType,
    kid: signingKey.kid,
    alg: 'EdDSA',
    issuedAt,
    payload: sanitizeObject(payload),
  };
  const canonical = canonicalJson(body);
  const payloadSha256 = sha256Hex(canonical);
  const signature = crypto
    .sign(null, Buffer.from(canonical, 'utf8'), crypto.createPrivateKey(signingKey.privateKeyPem))
    .toString('base64url');

  return {
    ...body,
    payloadSha256,
    signature,
  };
}

function verifyEd25519Certificate(cert, jwksOrSigningKeys) {
  if (!cert || typeof cert !== 'object' || !cert.signature || !cert.kid || !cert.certType) {
    return { valid: false, reason: 'MALFORMED_CERTIFICATE' };
  }
  const jwks = Array.isArray(jwksOrSigningKeys?.keys)
    ? jwksOrSigningKeys.keys
    : exportPublicJwks(jwksOrSigningKeys || {}).keys;

  const matched = jwks.find((k) => k.kid === cert.kid);
  if (!matched) {
    return { valid: false, reason: 'UNKNOWN_SIGNING_KID' };
  }

  const body = {
    certType: cert.certType,
    kid: cert.kid,
    alg: cert.alg || 'EdDSA',
    issuedAt: cert.issuedAt,
    payload: cert.payload,
  };
  const canonical = canonicalJson(body);
  const expectedSha = sha256Hex(canonical);
  if (cert.payloadSha256 && !safeTimingEqual(expectedSha, cert.payloadSha256)) {
    return { valid: false, reason: 'PAYLOAD_HASH_MISMATCH' };
  }

  try {
    const pubKey = crypto.createPublicKey({ key: matched, format: 'jwk' });
    const ok = crypto.verify(
      null,
      Buffer.from(canonical, 'utf8'),
      pubKey,
      Buffer.from(cert.signature, 'base64url'),
    );
    return ok ? { valid: true, kid: cert.kid, certType: cert.certType } : { valid: false, reason: 'INVALID_SIGNATURE' };
  } catch (err) {
    return { valid: false, reason: `VERIFY_ERROR:${err.message}` };
  }
}

// --- Salted Scrypt PIN Hashing ---
function hashPin(pin) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(pin), salt, 32).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifyPin(pin, storedHash) {
  if (!storedHash || typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, hex] = parts;
  const derived = crypto.scryptSync(String(pin || ''), salt, 32).toString('hex');
  return safeTimingEqual(derived, hex);
}

// --- Zero-Leakage Vendor Portal Token (AFVP1) ---
function issuePortalToken({ portalId, slug, vendorId, ttlSec = 3600 }, secret) {
  const nowSec = Math.floor(Date.now() / 1000);
  const claims = {
    typ: 'AFVP1',
    jti: randomId('jti', 8),
    portalId,
    slug,
    vendorId,
    iat: nowSec,
    exp: nowSec + Math.max(60, Number(ttlSec) || 3600),
  };
  const encoded = Buffer.from(canonicalJson(claims), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', String(secret)).update(encoded).digest('base64url');
  return {
    token: `AFVP1.${encoded}.${sig}`,
    claims,
  };
}

function verifyPortalToken(token, secret, revokedJtis = []) {
  if (!token || typeof token !== 'string') {
    return { valid: false, code: 'MISSING_PORTAL_TOKEN' };
  }
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'AFVP1') {
    return { valid: false, code: 'INVALID_PORTAL_TOKEN' };
  }
  const [, encoded, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', String(secret)).update(encoded).digest('base64url');
  if (!safeTimingEqual(sig, expectedSig)) {
    return { valid: false, code: 'INVALID_PORTAL_SIGNATURE' };
  }
  let claims;
  try {
    claims = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, code: 'CORRUPT_PORTAL_TOKEN' };
  }
  if (Array.isArray(revokedJtis) && revokedJtis.includes(claims.jti)) {
    return { valid: false, code: 'TOKEN_REVOKED' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (claims.exp < nowSec) {
    return { valid: false, code: 'TOKEN_EXPIRED' };
  }
  return { valid: true, claims };
}

// --- Scoped RBAC API Keys ---
function generateApiKey({ role = 'observer', label = 'API Key', allowedDepartments = null, allowedCostCenters = null, createdBy = 'system' }) {
  if (!ROLES.includes(role)) {
    throw new Error(`Invalid role "${role}"`);
  }
  const rawKey = `${ROLE_PREFIX[role]}${crypto.randomBytes(20).toString('hex')}`;
  const keyRecord = {
    id: randomId('key', 6),
    role,
    label: String(label || role).trim(),
    prefix: rawKey.slice(0, 14),
    keyHash: sha256Hex(rawKey),
    allowedDepartments: Array.isArray(allowedDepartments) && allowedDepartments.length > 0
      ? allowedDepartments.map((d) => String(d).trim().toLowerCase())
      : null,
    allowedCostCenters: Array.isArray(allowedCostCenters) && allowedCostCenters.length > 0
      ? allowedCostCenters.map((c) => String(c).trim().toUpperCase())
      : null,
    revoked: false,
    revokedAt: null,
    createdAt: new Date().toISOString(),
    createdBy: typeof createdBy === 'string' ? createdBy : (createdBy?.label || createdBy?.id || 'system'),
  };
  return { rawKey, keyRecord };
}

function authenticateApiKey(rawKey, apiKeys) {
  if (!rawKey || typeof rawKey !== 'string') return null;
  const cleaned = rawKey.replace(/^Bearer\s+/i, '').trim();
  if (!cleaned) return null;
  const hash = sha256Hex(cleaned);
  for (const key of apiKeys || []) {
    if (!key.revoked && safeTimingEqual(hash, key.keyHash)) {
      return key;
    }
  }
  return null;
}

function checkRole(actor, allowedRoles) {
  if (!actor) return false;
  if (actor.role === 'admin') return true;
  return allowedRoles.includes(actor.role);
}

function checkKeyScope(actor, { department = null, costCenter = null } = {}) {
  if (!actor) return { ok: false, reason: 'UNAUTHENTICATED' };
  if (actor.role === 'admin') return { ok: true };
  if (department && Array.isArray(actor.allowedDepartments) && actor.allowedDepartments.length > 0) {
    if (!actor.allowedDepartments.includes(String(department).trim().toLowerCase())) {
      return { ok: false, reason: `API key not scoped for department "${department}"` };
    }
  }
  if (costCenter && Array.isArray(actor.allowedCostCenters) && actor.allowedCostCenters.length > 0) {
    if (!actor.allowedCostCenters.includes(String(costCenter).trim().toUpperCase())) {
      return { ok: false, reason: `API key not scoped for cost center "${costCenter}"` };
    }
  }
  return { ok: true };
}

function actorLabel(actor) {
  if (!actor) return 'system';
  if (typeof actor === 'string') return actor;
  return actor.label || actor.id || actor.role || 'system';
}

// --- Hardened SSRF Guard ---
function decodeIpv4MappedIpv6(host) {
  const lower = String(host || '').toLowerCase().replace(/^\[|\]$/g, '');
  const dotted = lower.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (dotted) return dotted[1];
  const hexMatch = lower.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hexMatch) {
    const hi = parseInt(hexMatch[1], 16);
    const lo = parseInt(hexMatch[2], 16);
    return `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
  }
  return null;
}

function isPrivateOrReservedIpv4(ip) {
  const parts = ip.split('.').map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateOrReservedIpv6(host) {
  const clean = host.toLowerCase().replace(/^\[|\]$/g, '');
  if (clean === '::1' || clean === '::' || clean === '0:0:0:0:0:0:0:1') return true;
  if (clean.startsWith('fc') || clean.startsWith('fd') || clean.startsWith('fe80') || clean.startsWith('ff')) {
    return true;
  }
  const mapped = decodeIpv4MappedIpv6(clean);
  if (mapped && isPrivateOrReservedIpv4(mapped)) return true;
  return false;
}

function validateOutboundUrl(rawUrl, { allowLocalhost = false } = {}) {
  const input = String(rawUrl || '').trim();
  if (!input) {
    return { ok: false, code: 'SSRF_EMPTY_URL', error: 'Webhook URL is required' };
  }

  // Pre-parse raw authority check to block obfuscated decimal, hex, and octal IPs
  const authorityMatch = input.match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]+)/);
  if (authorityMatch) {
    const rawAuth = authorityMatch[1];
    if (rawAuth.includes('@')) {
      return { ok: false, code: 'SSRF_CREDENTIALS_FORBIDDEN', error: 'Credentials in outbound URL are forbidden' };
    }
    const rawHost = rawAuth.startsWith('[')
      ? rawAuth.slice(0, rawAuth.indexOf(']') + 1)
      : rawAuth.split(':')[0];
    if (/^(?:0x[0-9a-f]+|\d+)$/i.test(rawHost)) {
      return { ok: false, code: 'SSRF_NUMERIC_HOST_BLOCKED', error: 'Numeric/hex integer IP hosts are forbidden' };
    }
    if (/^0\d+\./.test(rawHost) || /\.0\d+/.test(rawHost) || /0x[0-9a-f]+/i.test(rawHost)) {
      const octSegments = rawHost.split('.');
      if (octSegments.every((s) => /^(?:0x[0-9a-f]+|\d+)$/i.test(s))) {
        return { ok: false, code: 'SSRF_NUMERIC_HOST_BLOCKED', error: 'Octal/hex dotted IP hosts are forbidden' };
      }
    }
  }

  let parsed;
  try {
    parsed = new URL(input);
  } catch {
    return { ok: false, code: 'SSRF_INVALID_URL', error: 'Invalid URL syntax' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, code: 'SSRF_PROTOCOL_FORBIDDEN', error: `Protocol "${parsed.protocol}" is forbidden` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, code: 'SSRF_CREDENTIALS_FORBIDDEN', error: 'Credentials in outbound URL are forbidden' };
  }

  const host = parsed.hostname.toLowerCase();
  const cleanHost = host.replace(/^\[|\]$/g, '');

  const metadataHosts = new Set([
    'metadata.google.internal',
    'metadata',
    '169.254.169.254',
    '100.100.100.200',
    'fd00:ec2::254',
  ]);
  if (metadataHosts.has(cleanHost)) {
    return { ok: false, code: 'SSRF_METADATA_BLOCKED', error: 'Cloud metadata endpoint is blocked' };
  }

  const mappedIpv4 = decodeIpv4MappedIpv6(cleanHost);
  if (mappedIpv4) {
    if (mappedIpv4 === '169.254.169.254' || mappedIpv4 === '100.100.100.200') {
      return { ok: false, code: 'SSRF_METADATA_BLOCKED', error: 'Mapped IPv6 metadata address is blocked' };
    }
    if (!(allowLocalhost && mappedIpv4 === '127.0.0.1') && isPrivateOrReservedIpv4(mappedIpv4)) {
      return { ok: false, code: 'SSRF_PRIVATE_IP_BLOCKED', error: 'Mapped IPv6 private address is blocked' };
    }
  }

  const isLoopback = cleanHost === 'localhost' || cleanHost.endsWith('.localhost') || cleanHost === '127.0.0.1' || cleanHost === '::1';
  if (isLoopback) {
    if (allowLocalhost) {
      return { ok: true, url: parsed.toString() };
    }
    return { ok: false, code: 'SSRF_LOCALHOST_BLOCKED', error: 'Loopback/localhost destinations are blocked' };
  }

  const ipVer = net.isIP(cleanHost);
  if (ipVer === 4 && isPrivateOrReservedIpv4(cleanHost)) {
    return { ok: false, code: 'SSRF_PRIVATE_IP_BLOCKED', error: 'Private/reserved IPv4 addresses are blocked' };
  }
  if (ipVer === 6 && isPrivateOrReservedIpv6(cleanHost)) {
    return { ok: false, code: 'SSRF_PRIVATE_IP_BLOCKED', error: 'Private/reserved IPv6 addresses are blocked' };
  }
  if (cleanHost.endsWith('.internal') || cleanHost.endsWith('.local')) {
    return { ok: false, code: 'SSRF_INTERNAL_DOMAIN_BLOCKED', error: 'Internal domain suffixes are blocked' };
  }

  return { ok: true, url: parsed.toString() };
}

module.exports = {
  ROLES,
  ROLE_PREFIX,
  randomId,
  sha256Hex,
  canonicalJson,
  sanitizeObject,
  normalizeSlug,
  escapeHtml,
  escapeCsvCell,
  buildBomCsv,
  safeTimingEqual,
  scrubSecretsDeep,
  generateSigningKeyPair,
  exportPublicJwks,
  signEd25519Certificate,
  verifyEd25519Certificate,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  generateApiKey,
  authenticateApiKey,
  checkRole,
  checkKeyScope,
  actorLabel,
  decodeIpv4MappedIpv6,
  validateOutboundUrl,
};
