'use strict';

const crypto = require('crypto');
const net = require('net');

const KEY_PREFIX_TO_ROLE = Object.freeze({
  if_adm_: 'admin',
  if_eng_: 'import_engineer',
  if_ops_: 'onboarding_ops',
  if_gov_: 'data_governance',
  if_app_: 'app_runtime',
  if_obs_: 'observer',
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
  if (prefix.endsWith('_') || prefix.endsWith('-')) return `${prefix}${hex}`;
  return `${prefix}_${hex}`;
}

function sha256Hex(input) {
  const data = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return crypto.createHash('sha256').update(data).digest('hex');
}

function hmacSha256Hex(secret, input) {
  const data = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return crypto.createHmac('sha256', String(secret)).update(data).digest('hex');
}

function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const hashA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(hashA, hashB) && Buffer.byteLength(a, 'utf8') === Buffer.byteLength(b, 'utf8');
}

function sanitizeObject(value, depth = 0) {
  if (depth > 32) return null;
  if (value === null || value === undefined) return value;
  if (typeof value !== 'object') return value;
  if (value instanceof Date) return value.toISOString();
  if (Array.isArray(value)) return value.map((item) => sanitizeObject(item, depth + 1));
  const clean = {};
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_OBJECT_KEYS.has(key)) continue;
    clean[key] = sanitizeObject(value[key], depth + 1);
  }
  return clean;
}

function canonicalJson(value) {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'boolean' || typeof value === 'number') return JSON.stringify(value);
  if (typeof value === 'string') return JSON.stringify(value);
  if (value instanceof Date) return JSON.stringify(value.toISOString());
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? 'null' : canonicalJson(item))).join(',')}]`;
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value)
      .filter((k) => !FORBIDDEN_OBJECT_KEYS.has(k) && value[k] !== undefined)
      .sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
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
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/-{2,}/g, '-')
    .replace(/^-+|-+$/g, '');
}

function isValidKey(key) {
  return typeof key === 'string' && /^[a-z0-9][a-z0-9_.-]{0,62}[a-z0-9]?$/.test(key);
}

function parseIsoTimestampMs(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value !== 'string' || !value.trim()) return null;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms : null;
}

const SECRET_PATTERNS = [
  { type: 'STRIPE_KEY', re: /\b(?:sk_live|rk_live|sk_test|pk_live)_[0-9a-zA-Z_]{12,99}\b/g, label: '[REDACTED_STRIPE_KEY]' },
  { type: 'AWS_KEY', re: /\bAKIA[0-9A-Z]{16}\b/g, label: '[REDACTED_AWS_KEY]' },
  { type: 'GITHUB_TOKEN', re: /\b(?:ghp|gho|ghu|ghs)_[0-9A-Za-z]{20,80}\b/g, label: '[REDACTED_GITHUB_TOKEN]' },
  { type: 'SLACK_TOKEN', re: /\bxox[baprs]-[0-9A-Za-z-]{16,80}\b/g, label: '[REDACTED_SLACK_TOKEN]' },
  { type: 'BEARER_TOKEN', re: /\bBearer\s+[A-Za-z0-9._~+/-]{20,256}=*/gi, label: 'Bearer [REDACTED_TOKEN]' },
  { type: 'DB_URI', re: /\b(?:postgres|postgresql|mysql|mongodb|redis|snowflake):\/\/[^:\s]+:[^@\s]+@/gi, label: '[REDACTED_DB_URI]@' },
  { type: 'SSN', re: /\b\d{3}-\d{2}-\d{4}\b/g, label: '[REDACTED_SSN]' },
  { type: 'CREDENTIAL', re: /(?:password|passwd|secret|api_key|apikey|private_key|token)\s*[:=]\s*['"]?[A-Za-z0-9._~/+=-]{8,128}['"]?/gi, label: '[REDACTED_CREDENTIAL]' },
];

function scrubSecretsFromText(text) {
  if (typeof text !== 'string' || !text) return { text: '', redactedCount: 0 };
  let out = text;
  let redactedCount = 0;
  for (const { re, label } of SECRET_PATTERNS) {
    re.lastIndex = 0;
    out = out.replace(re, () => {
      redactedCount += 1;
      return label;
    });
  }
  return { text: out, redactedCount };
}

function detectSecretsInCell(text) {
  if (typeof text !== 'string' || !text) return [];
  const hits = [];
  for (const { type, re } of SECRET_PATTERNS) {
    if (type === 'SSN') continue; // SSN handled by PII checks separately unless secret-flagged
    re.lastIndex = 0;
    if (re.test(text)) hits.push(type);
  }
  return hits;
}

function scrubSecretsDeep(value, depth = 0) {
  if (depth > 24) return { value: null, redactedCount: 0 };
  if (typeof value === 'string') {
    const res = scrubSecretsFromText(value);
    return { value: res.text, redactedCount: res.redactedCount };
  }
  if (Array.isArray(value)) {
    let total = 0;
    const arr = value.map((item) => {
      const res = scrubSecretsDeep(item, depth + 1);
      total += res.redactedCount;
      return res.value;
    });
    return { value: arr, redactedCount: total };
  }
  if (value && typeof value === 'object') {
    let total = 0;
    const out = {};
    for (const key of Object.keys(value)) {
      if (FORBIDDEN_OBJECT_KEYS.has(key)) continue;
      const res = scrubSecretsDeep(value[key], depth + 1);
      total += res.redactedCount;
      out[key] = res.value;
    }
    return { value: out, redactedCount: total };
  }
  return { value, redactedCount: 0 };
}

function isPrivateOrReservedIpv4(ip) {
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

function decodeIpv4MappedIpv6(host) {
  const cleaned = host.replace(/^\[|\]$/g, '').toLowerCase();
  const dotted = cleaned.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (dotted) return dotted[1];
  const hexMatch = cleaned.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hexMatch) {
    const hi = parseInt(hexMatch[1], 16);
    const lo = parseInt(hexMatch[2], 16);
    return `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
  }
  return null;
}

function isPrivateOrReservedIpv6(host) {
  const cleaned = host.replace(/^\[|\]$/g, '').toLowerCase();
  if (cleaned === '::1' || cleaned === '::' || cleaned === '0:0:0:0:0:0:0:1') return true;
  if (cleaned.startsWith('fc') || cleaned.startsWith('fd') || cleaned.startsWith('fe80')) return true;
  const mappedV4 = decodeIpv4MappedIpv6(cleaned);
  if (mappedV4) return isPrivateOrReservedIpv4(mappedV4);
  return false;
}

function hasObfuscatedNumericHost(rawUrl) {
  const m = String(rawUrl || '').match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]+)/);
  if (!m) return false;
  let authority = m[1];
  const atIdx = authority.lastIndexOf('@');
  if (atIdx !== -1) authority = authority.slice(atIdx + 1);
  if (authority.startsWith('[')) return false;
  const hostOnly = authority.split(':')[0].toLowerCase();
  if (!hostOnly) return false;
  if (/^\d+$/.test(hostOnly)) return true;
  if (/^0x[0-9a-f]+$/.test(hostOnly)) return true;
  const parts = hostOnly.split('.');
  if (parts.length >= 2 && parts.length <= 4 && parts.every((p) => /^(?:0x[0-9a-f]+|\d+)$/.test(p))) {
    if (parts.some((p) => p.startsWith('0x') || (p.length > 1 && p.startsWith('0')))) return true;
    if (parts.length !== 4) return true;
  }
  return false;
}

function validateOutboundUrl(rawUrl, opts = {}) {
  const allowLocalhost = Boolean(opts.allowLocalhost);
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return { ok: false, code: 'INVALID_URL', reason: 'Webhook URL is required' };
  }
  const trimmed = rawUrl.trim();
  if (hasObfuscatedNumericHost(trimmed)) {
    return { ok: false, code: 'SSRF_NUMERIC_HOST_BLOCKED', reason: 'Obfuscated decimal/hex/octal numeric hosts are blocked' };
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, code: 'INVALID_URL', reason: 'Malformed webhook URL' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, code: 'SSRF_SCHEME_BLOCKED', reason: 'Only http:// and https:// URLs are allowed' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, code: 'SSRF_CREDENTIALS_BLOCKED', reason: 'Embedded URL credentials are forbidden' };
  }
  const host = parsed.hostname.toLowerCase();
  const bareHost = host.replace(/^\[|\]$/g, '');
  if (!bareHost) {
    return { ok: false, code: 'INVALID_URL', reason: 'Missing hostname' };
  }
  if (CLOUD_METADATA_HOSTS.has(bareHost)) {
    return { ok: false, code: 'SSRF_METADATA_BLOCKED', reason: 'Cloud metadata endpoints are strictly blocked' };
  }
  const mappedV4 = decodeIpv4MappedIpv6(bareHost);
  if (mappedV4) {
    if (CLOUD_METADATA_HOSTS.has(mappedV4)) {
      return { ok: false, code: 'SSRF_METADATA_BLOCKED', reason: 'IPv4-mapped metadata endpoints are strictly blocked' };
    }
    return { ok: false, code: 'SSRF_IPV4_MAPPED_IPV6_BLOCKED', reason: 'IPv4-mapped IPv6 addresses are strictly blocked' };
  }
  const isLoopback = bareHost === 'localhost' || bareHost === '127.0.0.1' || bareHost === '::1';
  if (isLoopback) {
    if (allowLocalhost) {
      return { ok: true, normalizedUrl: parsed.toString(), host: bareHost };
    }
    return { ok: false, code: 'SSRF_LOOPBACK_BLOCKED', reason: 'Loopback hosts are blocked' };
  }
  if (bareHost.endsWith('.local') || bareHost.endsWith('.internal') || bareHost.endsWith('.localhost')) {
    return { ok: false, code: 'SSRF_INTERNAL_HOST_BLOCKED', reason: 'Internal/local domain suffixes are blocked' };
  }
  const ipType = net.isIP(bareHost);
  if (ipType === 4 && isPrivateOrReservedIpv4(bareHost)) {
    return { ok: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: 'Private or reserved IPv4 addresses are blocked' };
  }
  if (ipType === 6 && isPrivateOrReservedIpv6(bareHost)) {
    return { ok: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: 'Private or reserved IPv6 addresses are blocked' };
  }
  return { ok: true, normalizedUrl: parsed.toString(), host: bareHost };
}

function generateEd25519KeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubJwk = publicKey.export({ format: 'jwk' });
  const kid = `ifk_${crypto.randomBytes(6).toString('hex')}`;
  return {
    kid,
    kty: 'OKP',
    crv: 'Ed25519',
    use: 'sig',
    alg: 'EdDSA',
    x: pubJwk.x,
    publicKeyPem: publicKey.export({ format: 'pem', type: 'spki' }).toString(),
    privateKeyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }).toString(),
    createdAt: new Date().toISOString(),
    active: true,
  };
}

function exportPublicJwks(signingKeys) {
  const keys = (signingKeys?.keys || []).map((k) => ({
    kid: k.kid,
    kty: 'OKP',
    crv: 'Ed25519',
    use: 'sig',
    alg: 'EdDSA',
    x: k.x,
    active: k.kid === signingKeys.activeKid,
    createdAt: k.createdAt,
  }));
  return { keys };
}

function signEd25519Certificate(prefix, payload, keyRecord) {
  const cleanPayload = sanitizeObject({
    ...payload,
    certType: prefix,
    kid: keyRecord.kid,
    issuedAt: payload.issuedAt || new Date().toISOString(),
  });
  const canonical = canonicalJson(cleanPayload);
  const payloadHash = sha256Hex(canonical);
  const sig = crypto.sign(null, Buffer.from(`${prefix}.${canonical}`, 'utf8'), keyRecord.privateKeyPem);
  const payloadB64 = Buffer.from(canonical, 'utf8').toString('base64url');
  const sigB64 = sig.toString('base64url');
  const token = `${prefix}.${keyRecord.kid}.${payloadB64}.${sigB64}`;
  return {
    id: randomId('cert', 8),
    certType: prefix,
    kid: keyRecord.kid,
    payloadHash,
    payload: cleanPayload,
    signature: sigB64,
    token,
    issuedAt: cleanPayload.issuedAt,
  };
}

function verifyEd25519Certificate(certOrToken, jwks) {
  let token = null;
  if (typeof certOrToken === 'string') {
    token = certOrToken.trim();
  } else if (certOrToken && typeof certOrToken.token === 'string') {
    token = certOrToken.token.trim();
  }
  if (!token) {
    return { valid: false, reason: 'MISSING_TOKEN' };
  }
  const parts = token.split('.');
  if (parts.length !== 4) {
    return { valid: false, reason: 'MALFORMED_TOKEN' };
  }
  const [prefix, kid, payloadB64, sigB64] = parts;
  const keyList = Array.isArray(jwks) ? jwks : (jwks?.keys || []);
  const jwk = keyList.find((k) => k.kid === kid);
  if (!jwk) {
    return { valid: false, reason: 'UNKNOWN_KID', kid };
  }
  let canonical;
  let payload;
  try {
    canonical = Buffer.from(payloadB64, 'base64url').toString('utf8');
    payload = JSON.parse(canonical);
  } catch {
    return { valid: false, reason: 'INVALID_PAYLOAD_ENCODING' };
  }
  let pubKeyObj;
  try {
    pubKeyObj = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
      format: 'jwk',
    });
  } catch {
    return { valid: false, reason: 'INVALID_JWK' };
  }
  const sigBuf = Buffer.from(sigB64, 'base64url');
  const ok = crypto.verify(null, Buffer.from(`${prefix}.${canonical}`, 'utf8'), pubKeyObj, sigBuf);
  if (!ok) {
    return { valid: false, reason: 'SIGNATURE_INVALID', kid };
  }
  if (typeof certOrToken === 'object' && certOrToken.payload) {
    const suppliedCanonical = canonicalJson(sanitizeObject(certOrToken.payload));
    if (suppliedCanonical !== canonical) {
      return { valid: false, reason: 'PAYLOAD_MISMATCH', kid };
    }
  }
  return {
    valid: true,
    certType: prefix,
    kid,
    payloadHash: sha256Hex(canonical),
    payload,
  };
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
  const [, salt, expectedHex] = parts;
  const derived = crypto.scryptSync(String(pin ?? ''), salt, 32).toString('hex');
  return timingSafeEqualStr(derived, expectedHex);
}

function issuePortalToken(portalSecret, claims, ttlSeconds = 3600) {
  const nowSec = Math.floor(Date.now() / 1000);
  const body = sanitizeObject({
    ...claims,
    jti: randomId('jti', 8),
    iat: nowSec,
    exp: nowSec + Math.max(60, Math.min(86400, Number(ttlSeconds) || 3600)),
  });
  const encoded = Buffer.from(canonicalJson(body), 'utf8').toString('base64url');
  const mac = crypto.createHmac('sha256', portalSecret).update(`IFCP1.${encoded}`).digest('base64url');
  return {
    token: `IFCP1.${encoded}.${mac}`,
    jti: body.jti,
    expiresAt: new Date(body.exp * 1000).toISOString(),
    claims: body,
  };
}

function verifyPortalToken(portalSecret, token, revokedJtis = []) {
  if (typeof token !== 'string' || !token.startsWith('IFCP1.')) {
    return { valid: false, code: 'INVALID_PORTAL_TOKEN', reason: 'Malformed portal token' };
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    return { valid: false, code: 'INVALID_PORTAL_TOKEN', reason: 'Malformed portal token segments' };
  }
  const [, encoded, mac] = parts;
  const expected = crypto.createHmac('sha256', portalSecret).update(`IFCP1.${encoded}`).digest('base64url');
  if (!timingSafeEqualStr(mac, expected)) {
    return { valid: false, code: 'INVALID_PORTAL_TOKEN', reason: 'Invalid portal token signature' };
  }
  let claims;
  try {
    claims = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, code: 'INVALID_PORTAL_TOKEN', reason: 'Corrupt portal token payload' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof claims.exp !== 'number' || claims.exp < nowSec) {
    return { valid: false, code: 'PORTAL_TOKEN_EXPIRED', reason: 'Portal token expired' };
  }
  if (Array.isArray(revokedJtis) && revokedJtis.includes(claims.jti)) {
    return { valid: false, code: 'TOKEN_REVOKED', reason: 'Portal session token has been revoked' };
  }
  return { valid: true, claims };
}

function generateApiKey(role, label, options = {}) {
  const prefix = ROLE_TO_PREFIX[role];
  if (!prefix) {
    throw new Error(`Unsupported RBAC role: ${role}`);
  }
  const secretPart = crypto.randomBytes(18).toString('hex');
  const rawKey = `${prefix}${secretPart}`;
  const keyHash = sha256Hex(rawKey);
  const record = {
    id: randomId('key', 8),
    label: String(label || `${role} key`).slice(0, 120),
    role,
    prefix,
    hint: `${rawKey.slice(0, 11)}...${rawKey.slice(-4)}`,
    keyHash,
    allowedDomains: Array.isArray(options.allowedDomains) ? options.allowedDomains.map(String) : [],
    allowedBlueprints: Array.isArray(options.allowedBlueprints) ? options.allowedBlueprints.map(String) : [],
    revoked: false,
    revokedAt: null,
    createdAt: new Date().toISOString(),
    createdBy: options.createdBy || 'system',
  };
  return { rawKey, record };
}

function authenticateApiKey(rawKey, apiKeys) {
  if (typeof rawKey !== 'string' || !rawKey.trim()) return null;
  const trimmed = rawKey.trim();
  const keyHash = sha256Hex(trimmed);
  for (const k of apiKeys || []) {
    if (k.revoked) continue;
    if (timingSafeEqualStr(k.keyHash, keyHash)) {
      return {
        id: k.id,
        label: k.label,
        role: k.role,
        allowedDomains: k.allowedDomains || [],
        allowedBlueprints: k.allowedBlueprints || [],
      };
    }
  }
  return null;
}

function checkKeyScope(actor, blueprint) {
  if (!actor || actor.role === 'admin') return { allowed: true };
  if (blueprint) {
    if (Array.isArray(actor.allowedDomains) && actor.allowedDomains.length > 0) {
      if (!actor.allowedDomains.includes(blueprint.domain)) {
        return { allowed: false, code: 'KEY_SCOPE_FORBIDDEN', reason: `API key is restricted to domains: ${actor.allowedDomains.join(', ')}` };
      }
    }
    if (Array.isArray(actor.allowedBlueprints) && actor.allowedBlueprints.length > 0) {
      if (!actor.allowedBlueprints.includes(blueprint.blueprintKey)) {
        return { allowed: false, code: 'KEY_SCOPE_FORBIDDEN', reason: `API key is restricted to blueprints: ${actor.allowedBlueprints.join(', ')}` };
      }
    }
  }
  return { allowed: true };
}

function checkRole(actor, allowedRoles) {
  if (!actor) return false;
  if (actor.role === 'admin') return true;
  return allowedRoles.includes(actor.role);
}

function signWebhookPayload(secret, timestampSec, bodyStr, prevSecret = null) {
  const sigV1 = hmacSha256Hex(secret, `${timestampSec}.${bodyStr}`);
  const parts = [`t=${timestampSec}`, `v1=${sigV1}`];
  if (prevSecret) {
    const sigV0 = hmacSha256Hex(prevSecret, `${timestampSec}.${bodyStr}`);
    parts.push(`v0=${sigV0}`);
  }
  return parts.join(',');
}

function verifyWebhookSignatureHeader(headerValue, bodyStr, secret, opts = {}) {
  const toleranceSeconds = Number.isFinite(opts.toleranceSeconds) ? opts.toleranceSeconds : 300;
  const nowSec = Number.isFinite(opts.nowSec) ? opts.nowSec : Math.floor(Date.now() / 1000);
  if (typeof headerValue !== 'string' || !headerValue.trim()) {
    return { valid: false, reason: 'MISSING_SIGNATURE_HEADER' };
  }
  const fields = {};
  for (const part of headerValue.split(',')) {
    const [k, v] = part.trim().split('=');
    if (k && v) fields[k] = v;
  }
  const ts = Number(fields.t);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > toleranceSeconds) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const candidates = [fields.v1, fields.v0].filter(Boolean);
  if (candidates.length === 0) {
    return { valid: false, reason: 'MISSING_SIGNATURE_VALUE' };
  }
  const secrets = Array.isArray(secret) ? secret.filter(Boolean) : [secret].filter(Boolean);
  for (const sec of secrets) {
    const expected = hmacSha256Hex(sec, `${ts}.${bodyStr}`);
    for (const cand of candidates) {
      if (timingSafeEqualStr(expected, cand)) {
        return { valid: true, timestamp: ts };
      }
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

module.exports = {
  KEY_PREFIX_TO_ROLE,
  ROLE_TO_PREFIX,
  FORBIDDEN_OBJECT_KEYS,
  randomId,
  sha256Hex,
  hmacSha256Hex,
  timingSafeEqualStr,
  sanitizeObject,
  canonicalJson,
  escapeHtml,
  csvSafeCell,
  normalizeSlug,
  isValidKey,
  parseIsoTimestampMs,
  scrubSecretsFromText,
  detectSecretsInCell,
  scrubSecretsDeep,
  validateOutboundUrl,
  generateEd25519KeyPair,
  exportPublicJwks,
  signEd25519Certificate,
  verifyEd25519Certificate,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  generateApiKey,
  authenticateApiKey,
  checkKeyScope,
  checkRole,
  signWebhookPayload,
  verifyWebhookSignatureHeader,
};
