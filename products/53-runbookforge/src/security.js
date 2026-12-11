'use strict';

const crypto = require('crypto');
const net = require('net');

const KEY_PREFIX_TO_ROLE = Object.freeze({
  rf_adm_: 'admin',
  rf_cmd_: 'incident_commander',
  rf_sre_: 'sre_lead',
  rf_ops_: 'operator',
  rf_aud_: 'auditor',
  rf_obs_: 'observer',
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

const UNSAFE_SHELL_METACHAR_RE = /[;&|`$<>\\\r\n]/;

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
  if (typeof a !== 'string' || typeof b !== 'string') {
    return false;
  }
  const hashA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(b, 'utf8').digest();
  const digestsMatch = crypto.timingSafeEqual(hashA, hashB);
  return digestsMatch && Buffer.byteLength(a, 'utf8') === Buffer.byteLength(b, 'utf8');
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
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/-{2,}/g, '-')
    .replace(/^-+|-+$/g, '');
}

function isValidSlug(slug) {
  return typeof slug === 'string' && /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/.test(slug);
}

function parseIsoTimestampMs(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value !== 'string' || !value.trim()) return null;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms : null;
}

function validateSafeParamValue(name, rawValue, spec = {}) {
  const strVal = rawValue === null || rawValue === undefined ? '' : String(rawValue).trim();
  if (!strVal) {
    if (spec.required) {
      return { ok: false, code: 'MISSING_REQUIRED_PARAM', reason: `Required parameter '${name}' is missing` };
    }
    return { ok: true, value: '' };
  }
  if (strVal.length > 256) {
    return { ok: false, code: 'PARAM_TOO_LONG', reason: `Parameter '${name}' exceeds 256 characters` };
  }
  if (UNSAFE_SHELL_METACHAR_RE.test(strVal)) {
    return {
      ok: false,
      code: 'UNSAFE_PARAMETER_VALUE',
      reason: `Parameter '${name}' contains forbidden shell metacharacters`,
    };
  }
  const type = spec.type || 'string';
  if (type === 'number') {
    if (!/^-?\d+(?:\.\d+)?$/.test(strVal)) {
      return { ok: false, code: 'INVALID_PARAM_TYPE', reason: `Parameter '${name}' must be a valid number` };
    }
  } else if (type === 'boolean') {
    if (!['true', 'false'].includes(strVal.toLowerCase())) {
      return { ok: false, code: 'INVALID_PARAM_TYPE', reason: `Parameter '${name}' must be true or false` };
    }
  } else if (type === 'identifier') {
    if (!/^[a-zA-Z0-9._:/@-]{1,128}$/.test(strVal)) {
      return { ok: false, code: 'INVALID_PARAM_IDENTIFIER', reason: `Parameter '${name}' must be a safe identifier` };
    }
  } else if (type === 'enum') {
    const allowed = Array.isArray(spec.enumValues) ? spec.enumValues.map(String) : [];
    if (allowed.length > 0 && !allowed.includes(strVal)) {
      return {
        ok: false,
        code: 'INVALID_PARAM_ENUM',
        reason: `Parameter '${name}' must be one of: ${allowed.join(', ')}`,
      };
    }
  }
  return { ok: true, value: strVal };
}

function interpolateCommandTemplate(template, params = {}) {
  const tpl = String(template || '');
  return tpl.replace(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g, (_match, key) => {
    if (Object.prototype.hasOwnProperty.call(params, key) && params[key] !== undefined && params[key] !== null) {
      return String(params[key]);
    }
    return `{{${key}}}`;
  });
}

function extractTemplatePlaceholders(template) {
  const found = new Set();
  const tpl = String(template || '');
  const re = /\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g;
  let m;
  while ((m = re.exec(tpl)) !== null) {
    found.add(m[1]);
  }
  return Array.from(found);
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
    { re: /\b(?:postgres|postgresql|mysql|mongodb|redis):\/\/[^:\s]+:[^@\s]+@/gi, label: '[REDACTED_DB_URI]@' },
    { re: /(?:password|passwd|secret|api_key|apikey|token)\s*[:=]\s*['"]?[A-Za-z0-9._~/+=-]{8,128}['"]?/gi, label: '[REDACTED_CREDENTIAL]' },
  ];
  for (const { re, label } of patterns) {
    out = out.replace(re, () => {
      redactedCount += 1;
      return label;
    });
  }
  return { text: out, redactedCount };
}

function hashPin(pin, salt = null) {
  const normalizedPin = String(pin ?? '');
  const useSalt = salt || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(normalizedPin, useSalt, 32).toString('hex');
  return `${useSalt}:${derived}`;
}

function verifyPin(pin, storedHash) {
  if (typeof storedHash !== 'string' || !storedHash.includes(':')) return false;
  const [salt, expectedHex] = storedHash.split(':');
  if (!salt || !expectedHex) return false;
  const computed = crypto.scryptSync(String(pin ?? ''), salt, 32).toString('hex');
  return timingSafeEqualStr(computed, expectedHex);
}

function generateApiKey(role = 'observer') {
  const prefix = ROLE_TO_PREFIX[role] || ROLE_TO_PREFIX.observer;
  const token = `${prefix}${crypto.randomBytes(24).toString('hex')}`;
  return {
    token,
    prefix: token.slice(0, 14),
    keyHash: sha256Hex(token),
    role: KEY_PREFIX_TO_ROLE[prefix] || 'observer',
  };
}

function generateEd25519KeyPair(kid = null) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicJwk = publicKey.export({ format: 'jwk' });
  const privatePem = privateKey.export({ format: 'pem', type: 'pkcs8' });
  const publicPem = publicKey.export({ format: 'pem', type: 'spki' });
  const keyId = kid || randomId('rfk_', 6);
  return {
    kid: keyId,
    kty: 'OKP',
    crv: 'Ed25519',
    use: 'sig',
    alg: 'EdDSA',
    x: publicJwk.x,
    publicPem,
    privatePem,
    createdAt: new Date().toISOString(),
    active: true,
  };
}

function buildJwks(signingKeys) {
  const keys = Array.isArray(signingKeys?.keys) ? signingKeys.keys : [];
  return {
    keys: keys.map((k) => ({
      kid: k.kid,
      kty: 'OKP',
      crv: 'Ed25519',
      use: 'sig',
      alg: 'EdDSA',
      x: k.x,
    })),
  };
}

function signCertificate(certType, payload, signingKey) {
  const issuedAt = new Date().toISOString();
  const certId = randomId(`${String(certType).toLowerCase()}_`, 8);
  const envelope = {
    version: '1.0',
    type: certType,
    certId,
    kid: signingKey.kid,
    issuedAt,
    payload: sanitizeObject(payload),
  };
  const canonical = canonicalJson(envelope);
  const privateKeyObj = crypto.createPrivateKey(signingKey.privatePem);
  const sig = crypto.sign(null, Buffer.from(canonical, 'utf8'), privateKeyObj).toString('base64url');
  return {
    ...envelope,
    payloadSha256: sha256Hex(canonicalJson(envelope.payload)),
    signature: sig,
  };
}

function verifyCertificateWithJwks(cert, jwks) {
  if (!cert || typeof cert !== 'object' || !cert.signature || !cert.kid) {
    return { valid: false, reason: 'MALFORMED_CERTIFICATE' };
  }
  const keyList = Array.isArray(jwks?.keys) ? jwks.keys : [];
  const jwk = keyList.find((k) => k.kid === cert.kid);
  if (!jwk) {
    return { valid: false, reason: 'UNKNOWN_KID' };
  }
  const envelope = {
    version: cert.version,
    type: cert.type,
    certId: cert.certId,
    kid: cert.kid,
    issuedAt: cert.issuedAt,
    payload: cert.payload,
  };
  const canonical = canonicalJson(envelope);
  const expectedPayloadSha = sha256Hex(canonicalJson(cert.payload));
  if (cert.payloadSha256 && !timingSafeEqualStr(cert.payloadSha256, expectedPayloadSha)) {
    return { valid: false, reason: 'PAYLOAD_HASH_MISMATCH' };
  }
  try {
    const publicKeyObj = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
      format: 'jwk',
    });
    const ok = crypto.verify(
      null,
      Buffer.from(canonical, 'utf8'),
      publicKeyObj,
      Buffer.from(String(cert.signature), 'base64url')
    );
    return ok ? { valid: true, kid: cert.kid, type: cert.type } : { valid: false, reason: 'INVALID_SIGNATURE' };
  } catch (err) {
    return { valid: false, reason: `VERIFY_ERROR:${err.message}` };
  }
}

function signPortalToken(payload, secret, ttlSeconds = 86400) {
  const nowSec = Math.floor(Date.now() / 1000);
  const body = {
    typ: 'RFIP1',
    jti: randomId('jti_', 10),
    iat: nowSec,
    exp: nowSec + Math.max(60, Number(ttlSeconds) || 86400),
    ...sanitizeObject(payload),
  };
  const encoded = Buffer.from(canonicalJson(body), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', String(secret)).update(encoded).digest('base64url');
  return {
    token: `RFIP1.${encoded}.${sig}`,
    jti: body.jti,
    expiresAt: new Date(body.exp * 1000).toISOString(),
  };
}

function verifyPortalToken(token, secret, revokedJtis = []) {
  if (typeof token !== 'string' || !token.startsWith('RFIP1.')) {
    return { valid: false, code: 'INVALID_TOKEN', reason: 'Malformed portal token prefix' };
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    return { valid: false, code: 'INVALID_TOKEN', reason: 'Malformed portal token segments' };
  }
  const [, encoded, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', String(secret)).update(encoded).digest('base64url');
  if (!timingSafeEqualStr(sig, expectedSig)) {
    return { valid: false, code: 'INVALID_SIGNATURE', reason: 'Portal token signature mismatch' };
  }
  let claims;
  try {
    claims = sanitizeObject(JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')));
  } catch {
    return { valid: false, code: 'INVALID_TOKEN', reason: 'Unparseable portal token claims' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (!claims.exp || nowSec > claims.exp) {
    return { valid: false, code: 'TOKEN_EXPIRED', reason: 'Portal token has expired' };
  }
  if (claims.jti && Array.isArray(revokedJtis) && revokedJtis.includes(claims.jti)) {
    return { valid: false, code: 'TOKEN_REVOKED', reason: 'Portal token has been revoked' };
  }
  return { valid: true, claims };
}

function encryptEnvelope(plaintext, keyHex, aadString) {
  const key = Buffer.from(keyHex, 'hex');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(String(aadString || ''), 'utf8'));
  const plainBuf = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(String(plaintext), 'utf8');
  const ciphertext = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    alg: 'AES-256-GCM',
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
    aadHash: sha256Hex(String(aadString || '')),
  };
}

function decryptEnvelope(envelope, keyHex, aadString) {
  const key = Buffer.from(keyHex, 'hex');
  const iv = Buffer.from(envelope.iv, 'base64');
  const authTag = Buffer.from(envelope.authTag, 'base64');
  const ciphertext = Buffer.from(envelope.ciphertext, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(Buffer.from(String(aadString || ''), 'utf8'));
  decipher.setAuthTag(authTag);
  const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return plain.toString('utf8');
}

function decodeIpv4MappedIpv6(host) {
  const cleaned = String(host || '').replace(/^\[|\]$/g, '').toLowerCase();
  const dotted = cleaned.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/i);
  if (dotted) return dotted[1];
  const hexMatch = cleaned.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
  if (hexMatch) {
    const hi = parseInt(hexMatch[1], 16);
    const lo = parseInt(hexMatch[2], 16);
    return `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
  }
  return null;
}

function isPrivateIpv4(ip) {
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

function isPrivateIpv6(host) {
  const cleaned = String(host || '').replace(/^\[|\]$/g, '').toLowerCase();
  if (cleaned === '::' || cleaned === '::1') return true;
  if (cleaned.startsWith('fe80:') || cleaned.startsWith('fc') || cleaned.startsWith('fd')) return true;
  if (cleaned.startsWith('ff')) return true;
  return false;
}

function extractRawAuthorityHost(rawUrl) {
  const match = String(rawUrl || '').trim().match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]+)/);
  if (!match) return null;
  let authority = match[1];
  const atIdx = authority.lastIndexOf('@');
  if (atIdx !== -1) authority = authority.slice(atIdx + 1);
  if (authority.startsWith('[')) {
    const endBracket = authority.indexOf(']');
    return endBracket !== -1 ? authority.slice(0, endBracket + 1) : authority;
  }
  const colonIdx = authority.indexOf(':');
  return colonIdx !== -1 ? authority.slice(0, colonIdx) : authority;
}

function isObfuscatedNumericHost(rawHost) {
  if (!rawHost) return false;
  const h = rawHost.trim().toLowerCase();
  if (/^\d+$/.test(h)) return true;
  if (/^0x[0-9a-f]+$/.test(h)) return true;
  if (/^(\d+|0x[0-9a-f]+)(\.(\d+|0x[0-9a-f]+)){1,3}$/.test(h)) {
    const segs = h.split('.');
    if (segs.length !== 4) return true;
    for (const seg of segs) {
      if (/^0x/i.test(seg)) return true;
      if (seg.length > 1 && seg.startsWith('0')) return true;
    }
  }
  return false;
}

function validateOutboundUrl(rawUrl, opts = {}) {
  const allowLocalhost = Boolean(opts.allowLocalhost);
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return { ok: false, code: 'INVALID_URL', reason: 'URL is required' };
  }
  const rawHost = extractRawAuthorityHost(rawUrl);
  if (rawHost && isObfuscatedNumericHost(rawHost)) {
    return {
      ok: false,
      code: 'SSRF_NUMERIC_HOST_BLOCKED',
      reason: `Obfuscated numeric/hex/octal host blocked: ${rawHost}`,
    };
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, code: 'INVALID_URL', reason: 'Malformed URL' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, code: 'SSRF_PROTOCOL_BLOCKED', reason: `Unsupported protocol: ${parsed.protocol}` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, code: 'SSRF_CREDENTIALS_BLOCKED', reason: 'Embedded URL credentials are forbidden' };
  }
  const hostname = parsed.hostname.toLowerCase();
  const bareHost = hostname.replace(/^\[|\]$/g, '');

  if (CLOUD_METADATA_HOSTS.has(bareHost)) {
    return { ok: false, code: 'SSRF_METADATA_BLOCKED', reason: `Cloud metadata host blocked: ${bareHost}` };
  }

  const mappedIpv4 = decodeIpv4MappedIpv6(bareHost);
  if (mappedIpv4) {
    if (CLOUD_METADATA_HOSTS.has(mappedIpv4)) {
      return { ok: false, code: 'SSRF_METADATA_BLOCKED', reason: `IPv4-mapped metadata host blocked: ${bareHost}` };
    }
    if (!allowLocalhost && isPrivateIpv4(mappedIpv4)) {
      return { ok: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: `IPv4-mapped private IP blocked: ${bareHost}` };
    }
  }

  if (bareHost === 'localhost' || bareHost.endsWith('.localhost') || bareHost.endsWith('.internal')) {
    if (!(allowLocalhost && bareHost === 'localhost')) {
      return { ok: false, code: 'SSRF_LOCALHOST_BLOCKED', reason: `Internal/localhost host blocked: ${bareHost}` };
    }
  }

  const ipVer = net.isIP(bareHost);
  if (ipVer === 4) {
    const isLoopback = bareHost.startsWith('127.');
    if (isPrivateIpv4(bareHost) && !(allowLocalhost && isLoopback)) {
      return { ok: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: `Private IPv4 address blocked: ${bareHost}` };
    }
  } else if (ipVer === 6) {
    const isLoopback = bareHost === '::1';
    if (isPrivateIpv6(bareHost) && !(allowLocalhost && isLoopback)) {
      return { ok: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: `Private IPv6 address blocked: ${bareHost}` };
    }
  }

  return { ok: true, url: parsed.toString(), hostname: bareHost };
}

function signWebhookPayload(payloadStr, secrets, timestampSec = null) {
  const ts = timestampSec || Math.floor(Date.now() / 1000);
  const list = Array.isArray(secrets) ? secrets.filter(Boolean) : [secrets].filter(Boolean);
  const sigs = list.map((sec) => {
    const digest = crypto.createHmac('sha256', String(sec)).update(`${ts}.${payloadStr}`).digest('hex');
    return `v1=${digest}`;
  });
  return {
    timestamp: String(ts),
    header: `t=${ts},${sigs.join(',')}`,
  };
}

function verifyWebhookSignature(payloadStr, headerValue, secrets, toleranceSec = 300) {
  if (!headerValue || typeof headerValue !== 'string') {
    return { valid: false, reason: 'MISSING_SIGNATURE_HEADER' };
  }
  const parts = headerValue.split(',').map((p) => p.trim());
  const tPart = parts.find((p) => p.startsWith('t='));
  const v1Parts = parts.filter((p) => p.startsWith('v1=')).map((p) => p.slice(3));
  if (!tPart || v1Parts.length === 0) {
    return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
  }
  const ts = Number(tPart.slice(2));
  if (!Number.isFinite(ts)) {
    return { valid: false, reason: 'INVALID_TIMESTAMP' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > toleranceSec) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const list = Array.isArray(secrets) ? secrets.filter(Boolean) : [secrets].filter(Boolean);
  for (const sec of list) {
    const expected = crypto.createHmac('sha256', String(sec)).update(`${ts}.${payloadStr}`).digest('hex');
    for (const candidate of v1Parts) {
      if (timingSafeEqualStr(candidate, expected)) {
        return { valid: true, timestamp: ts };
      }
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
  isValidSlug,
  parseIsoTimestampMs,
  validateSafeParamValue,
  interpolateCommandTemplate,
  extractTemplatePlaceholders,
  scrubSecretsFromText,
  hashPin,
  verifyPin,
  generateApiKey,
  generateEd25519KeyPair,
  buildJwks,
  signCertificate,
  verifyCertificateWithJwks,
  signPortalToken,
  verifyPortalToken,
  encryptEnvelope,
  decryptEnvelope,
  decodeIpv4MappedIpv6,
  validateOutboundUrl,
  signWebhookPayload,
  verifyWebhookSignature,
};
