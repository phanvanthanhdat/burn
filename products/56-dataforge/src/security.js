'use strict';

const crypto = require('crypto');
const net = require('net');

const KEY_PREFIX_TO_ROLE = Object.freeze({
  df_adm_: 'admin',
  df_eng_: 'data_engineer',
  df_anl_: 'analytics_engineer',
  df_gov_: 'data_governance',
  df_con_: 'pipeline_runtime',
  df_obs_: 'observer',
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
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeObject(item, depth + 1));
  }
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

function scrubSecretsFromText(text) {
  if (typeof text !== 'string' || !text) return { text: '', redactedCount: 0 };
  let out = text;
  let redactedCount = 0;
  const patterns = [
    { re: /\b(?:sk_live|rk_live|sk_test|pk_live)_[0-9a-zA-Z_]{12,99}\b/g, label: '[REDACTED_STRIPE_KEY]' },
    { re: /\bAKIA[0-9A-Z]{16}\b/g, label: '[REDACTED_AWS_KEY]' },
    { re: /\b(?:ghp|gho|ghu|ghs)_[0-9A-Za-z]{20,80}\b/g, label: '[REDACTED_GITHUB_TOKEN]' },
    { re: /\bxox[baprs]-[0-9A-Za-z-]{16,80}\b/g, label: '[REDACTED_SLACK_TOKEN]' },
    { re: /\bBearer\s+[A-Za-z0-9._~+/-]{20,256}=*/gi, label: 'Bearer [REDACTED_TOKEN]' },
    { re: /\b(?:postgres|postgresql|mysql|mongodb|redis|snowflake):\/\/[^:\s]+:[^@\s]+@/gi, label: '[REDACTED_DB_URI]@' },
    { re: /\b\d{3}-\d{2}-\d{4}\b/g, label: '[REDACTED_SSN]' },
    { re: /(?:password|passwd|secret|api_key|apikey|private_key|token)\s*[:=]\s*['"]?[A-Za-z0-9._~/+=-]{8,128}['"]?/gi, label: '[REDACTED_CREDENTIAL]' },
  ];
  for (const { re, label } of patterns) {
    out = out.replace(re, () => {
      redactedCount += 1;
      return label;
    });
  }
  return { text: out, redactedCount };
}

function detectUnmaskedPiiInText(text) {
  if (typeof text !== 'string' || !text) return [];
  const hits = [];
  const checks = [
    { type: 'EMAIL', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b/ },
    { type: 'SSN', re: /\b\d{3}-\d{2}-\d{4}\b/ },
    { type: 'STRIPE_KEY', re: /\b(?:sk_live|rk_live|sk_test)_[0-9a-zA-Z_]{12,99}\b/ },
    { type: 'AWS_KEY', re: /\bAKIA[0-9A-Z]{16}\b/ },
    { type: 'DB_URI', re: /\b(?:postgres|postgresql|mysql|mongodb|redis|snowflake):\/\/[^:\s]+:[^@\s]+@/i },
  ];
  for (const c of checks) {
    if (c.re.test(text)) hits.push(c.type);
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
    if (parts.some((p) => p.startsWith('0x') || (p.length > 1 && p.startsWith('0')))) {
      return true;
    }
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
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, code: 'SSRF_SCHEME_BLOCKED', reason: `Protocol ${parsed.protocol} is not allowed` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, code: 'SSRF_CREDENTIALS_BLOCKED', reason: 'Embedded URL credentials are forbidden' };
  }
  const host = parsed.hostname.toLowerCase();
  const bareHost = host.replace(/^\[|\]$/g, '');

  if (CLOUD_METADATA_HOSTS.has(bareHost)) {
    return { ok: false, code: 'SSRF_METADATA_BLOCKED', reason: 'Cloud metadata endpoints are strictly blocked' };
  }
  const mappedV4 = decodeIpv4MappedIpv6(bareHost);
  if (mappedV4 && CLOUD_METADATA_HOSTS.has(mappedV4)) {
    return { ok: false, code: 'SSRF_METADATA_BLOCKED', reason: 'IPv4-mapped cloud metadata endpoints are strictly blocked' };
  }

  const isLocalHostName = bareHost === 'localhost' || bareHost.endsWith('.localhost') || bareHost === '127.0.0.1' || bareHost === '::1';
  if (isLocalHostName) {
    if (allowLocalhost) {
      return { ok: true, url: parsed.toString() };
    }
    return { ok: false, code: 'SSRF_LOOPBACK_BLOCKED', reason: 'Loopback webhook destinations are blocked' };
  }

  if (bareHost.endsWith('.local') || bareHost.endsWith('.internal')) {
    return { ok: false, code: 'SSRF_INTERNAL_HOST_BLOCKED', reason: 'Internal DNS suffixes are blocked' };
  }

  const ipType = net.isIP(bareHost);
  if (ipType === 4 && isPrivateOrReservedIpv4(bareHost)) {
    return { ok: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: `Private or reserved IPv4 (${bareHost}) is blocked` };
  }
  if (ipType === 6 && isPrivateOrReservedIpv6(bareHost)) {
    return { ok: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: `Private or reserved IPv6 (${bareHost}) is blocked` };
  }

  return { ok: true, url: parsed.toString() };
}

function generateApiKey(role = 'observer') {
  const prefix = ROLE_TO_PREFIX[role] || 'df_obs_';
  const plaintext = `${prefix}${crypto.randomBytes(24).toString('hex')}`;
  return {
    plaintext,
    prefix,
    keyHash: sha256Hex(plaintext),
    masked: `${plaintext.slice(0, 12)}...${plaintext.slice(-4)}`,
  };
}

function inferRoleFromKey(plaintext) {
  if (typeof plaintext !== 'string') return null;
  for (const [prefix, role] of Object.entries(KEY_PREFIX_TO_ROLE)) {
    if (plaintext.startsWith(prefix)) return role;
  }
  return null;
}

function generateEd25519KeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicJwk = publicKey.export({ format: 'jwk' });
  const kid = `dfk_${sha256Hex(canonicalJson(publicJwk)).slice(0, 16)}`;
  return {
    kid,
    alg: 'EdDSA',
    kty: 'OKP',
    crv: 'Ed25519',
    x: publicJwk.x,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    createdAt: new Date().toISOString(),
    active: true,
  };
}

function buildJwks(signingKeys) {
  const list = Array.isArray(signingKeys?.keys) ? signingKeys.keys : [];
  return {
    keys: list.map((k) => ({
      kid: k.kid,
      kty: 'OKP',
      crv: 'Ed25519',
      alg: 'EdDSA',
      use: 'sig',
      x: k.x,
      active: k.kid === signingKeys.activeKid,
      createdAt: k.createdAt,
    })),
  };
}

function signCertificate(certType, payload, signingKey) {
  const issuedAt = new Date().toISOString();
  const body = sanitizeObject({
    certType,
    certVersion: '1.0',
    certId: randomId(certType.toLowerCase(), 8),
    kid: signingKey.kid,
    issuedAt,
    payload,
  });
  const canonical = canonicalJson(body);
  const payloadSha256 = sha256Hex(canonical);
  const signature = crypto
    .sign(null, Buffer.from(canonical, 'utf8'), signingKey.privateKeyPem)
    .toString('base64url');
  return {
    ...body,
    payloadSha256,
    signature,
  };
}

function verifyCertificateWithJwks(cert, jwks) {
  if (!cert || typeof cert !== 'object' || !cert.signature || !cert.kid) {
    return { valid: false, reason: 'MISSING_SIGNATURE_OR_KID' };
  }
  const keys = Array.isArray(jwks?.keys) ? jwks.keys : [];
  const jwk = keys.find((k) => k.kid === cert.kid);
  if (!jwk) {
    return { valid: false, reason: 'UNKNOWN_SIGNING_KEY' };
  }
  const { signature, payloadSha256, ...body } = cert;
  const canonical = canonicalJson(body);
  const expectedHash = sha256Hex(canonical);
  if (payloadSha256 && !timingSafeEqualStr(payloadSha256, expectedHash)) {
    return { valid: false, reason: 'PAYLOAD_DIGEST_MISMATCH' };
  }
  try {
    const pubKey = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
      format: 'jwk',
    });
    const ok = crypto.verify(
      null,
      Buffer.from(canonical, 'utf8'),
      pubKey,
      Buffer.from(signature, 'base64url')
    );
    if (!ok) return { valid: false, reason: 'INVALID_ED25519_SIGNATURE' };
    return { valid: true, kid: cert.kid, certType: cert.certType, certId: cert.certId };
  } catch (err) {
    return { valid: false, reason: `VERIFY_ERROR: ${err.message}` };
  }
}

function hashPin(pin) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(pin), salt, 32).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifyPin(pin, storedHash) {
  if (typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, expectedHex] = parts;
  const derived = crypto.scryptSync(String(pin), salt, 32).toString('hex');
  return timingSafeEqualStr(derived, expectedHex);
}

function signPortalToken(claims, secret, ttlSec = 86400) {
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = sanitizeObject({
    ...claims,
    jti: randomId('jti', 10),
    iat: nowSec,
    exp: nowSec + ttlSec,
  });
  const encoded = Buffer.from(canonicalJson(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', String(secret)).update(`DFCP1.${encoded}`).digest('base64url');
  return {
    token: `DFCP1.${encoded}.${sig}`,
    jti: payload.jti,
    expiresAt: new Date(payload.exp * 1000).toISOString(),
  };
}

function verifyPortalToken(token, secret, revokedJtis = []) {
  if (typeof token !== 'string' || !token.startsWith('DFCP1.')) {
    return { valid: false, code: 'INVALID_PORTAL_TOKEN', reason: 'Malformed portal token' };
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    return { valid: false, code: 'INVALID_PORTAL_TOKEN', reason: 'Invalid token structure' };
  }
  const [, encoded, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', String(secret)).update(`DFCP1.${encoded}`).digest('base64url');
  if (!timingSafeEqualStr(sig, expectedSig)) {
    return { valid: false, code: 'INVALID_PORTAL_TOKEN', reason: 'Signature verification failed' };
  }
  let claims;
  try {
    claims = sanitizeObject(JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')));
  } catch {
    return { valid: false, code: 'INVALID_PORTAL_TOKEN', reason: 'Corrupt token claims' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (!claims.exp || nowSec >= claims.exp) {
    return { valid: false, code: 'TOKEN_EXPIRED', reason: 'Portal token expired' };
  }
  if (Array.isArray(revokedJtis) && revokedJtis.includes(claims.jti)) {
    return { valid: false, code: 'TOKEN_REVOKED', reason: 'Portal token has been revoked' };
  }
  return { valid: true, claims };
}

function encryptAes256Gcm(plaintext, keyHex, aad) {
  const key = Buffer.from(keyHex, 'hex');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(String(aad), 'utf8'));
  const ct = Buffer.concat([cipher.update(Buffer.from(String(plaintext), 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    ivHex: iv.toString('hex'),
    tagHex: tag.toString('hex'),
    ciphertextBase64: ct.toString('base64'),
  };
}

function decryptAes256Gcm(envelope, keyHex, aad) {
  const key = Buffer.from(keyHex, 'hex');
  const iv = Buffer.from(envelope.ivHex, 'hex');
  const tag = Buffer.from(envelope.tagHex, 'hex');
  const ct = Buffer.from(envelope.ciphertextBase64, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(Buffer.from(String(aad), 'utf8'));
  decipher.setAuthTag(tag);
  const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
  return pt.toString('utf8');
}

function signWebhookPayload(bodyStr, secret, previousSecret = null, timestampSec = null) {
  const ts = timestampSec || Math.floor(Date.now() / 1000);
  const base = `${ts}.${bodyStr}`;
  const v1 = hmacSha256Hex(secret, base);
  const parts = [`t=${ts}`, `v1=${v1}`];
  if (previousSecret) {
    parts.push(`v0=${hmacSha256Hex(previousSecret, base)}`);
  }
  return {
    timestamp: String(ts),
    signatureHeader: parts.join(','),
  };
}

function verifyWebhookSignature(bodyStr, signatureHeader, secret, opts = {}) {
  const toleranceSec = opts.toleranceSec ?? 300;
  const previousSecret = opts.previousSecret || null;
  if (!signatureHeader || typeof signatureHeader !== 'string') {
    return { valid: false, reason: 'MISSING_SIGNATURE_HEADER' };
  }
  const map = {};
  for (const part of signatureHeader.split(',')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      map[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
    }
  }
  const ts = Number(map.t);
  if (!Number.isFinite(ts)) {
    return { valid: false, reason: 'INVALID_TIMESTAMP' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > toleranceSec) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const base = `${ts}.${bodyStr}`;
  const expectedV1 = hmacSha256Hex(secret, base);
  if (map.v1 && timingSafeEqualStr(map.v1, expectedV1)) {
    return { valid: true, matched: 'v1', timestamp: ts };
  }
  if (previousSecret) {
    const expectedPrev = hmacSha256Hex(previousSecret, base);
    if ((map.v0 && timingSafeEqualStr(map.v0, expectedPrev)) || (map.v1 && timingSafeEqualStr(map.v1, expectedPrev))) {
      return { valid: true, matched: 'previous', timestamp: ts };
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

module.exports = {
  KEY_PREFIX_TO_ROLE,
  ROLE_TO_PREFIX,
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
  detectUnmaskedPiiInText,
  scrubSecretsDeep,
  validateOutboundUrl,
  generateApiKey,
  inferRoleFromKey,
  generateEd25519KeyPair,
  buildJwks,
  signCertificate,
  verifyCertificateWithJwks,
  hashPin,
  verifyPin,
  signPortalToken,
  verifyPortalToken,
  encryptAes256Gcm,
  decryptAes256Gcm,
  signWebhookPayload,
  verifyWebhookSignature,
};
