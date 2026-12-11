'use strict';

const crypto = require('node:crypto');

function stableStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableStringify(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  const parts = [];
  for (const k of keys) {
    if (value[k] === undefined) continue;
    parts.push(`${JSON.stringify(k)}:${stableStringify(value[k])}`);
  }
  return `{${parts.join(',')}}`;
}

function sha256Hex(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function randomId(prefix, bytes = 8) {
  return `${prefix}_${crypto.randomBytes(bytes).toString('hex')}`;
}

function actorLabel(actor) {
  if (!actor) return 'system';
  if (typeof actor === 'string') return actor;
  return String(actor.id || actor.name || actor.role || 'unknown');
}

const ACCESS_KEY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

function generateAccessKey() {
  const bytes = crypto.randomBytes(16);
  let raw = '';
  for (let i = 0; i < 16; i += 1) {
    raw += ACCESS_KEY_ALPHABET[bytes[i] % ACCESS_KEY_ALPHABET.length];
  }
  return `WF-${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}-${raw.slice(12, 16)}`;
}

function normalizeAccessKey(key) {
  return String(key || '')
    .trim()
    .toUpperCase()
    .replace(/\s+/g, '');
}

function generateEd25519KeyPair(kidPrefix = 'wfk') {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const kid = `${kidPrefix}_${crypto.randomBytes(4).toString('hex')}`;
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const jwk = publicKey.export({ format: 'jwk' });
  return {
    kid,
    createdAt: new Date().toISOString(),
    status: 'active',
    publicKeyPem,
    privateKeyPem,
    jwk: { ...jwk, kid, alg: 'EdDSA', use: 'sig' },
  };
}

function ensureSigningKeys(state) {
  if (!Array.isArray(state.signingKeys) || state.signingKeys.length === 0) {
    state.signingKeys = [generateEd25519KeyPair('wfk')];
  }
  let active = state.signingKeys.find((k) => k.status === 'active');
  if (!active) {
    active = generateEd25519KeyPair('wfk');
    state.signingKeys.unshift(active);
  }
  return active;
}

function rotateSigningKeys(state) {
  ensureSigningKeys(state);
  const rotatedAt = new Date().toISOString();
  for (const k of state.signingKeys) {
    if (k.status === 'active') {
      k.status = 'previous';
      k.retiredAt = rotatedAt;
    }
  }
  const next = generateEd25519KeyPair('wfk');
  state.signingKeys.unshift(next);
  if (state.signingKeys.length > 4) {
    state.signingKeys = state.signingKeys.slice(0, 4);
  }
  return next;
}

function getJwks(state) {
  ensureSigningKeys(state);
  return {
    keys: state.signingKeys.map((k) => ({
      ...k.jwk,
      kid: k.kid,
      status: k.status,
      createdAt: k.createdAt,
    })),
  };
}

function signCertificate(state, versionPrefix, payload) {
  const activeKey = ensureSigningKeys(state);
  const issuedAt = new Date().toISOString();
  const certId = `${versionPrefix}_${crypto.randomBytes(6).toString('hex')}`;
  const canonical = stableStringify(payload);
  const payloadSha256 = sha256Hex(canonical);
  const signingInput = `${versionPrefix}.${certId}.${payloadSha256}.${issuedAt}`;
  const privateKeyObj = crypto.createPrivateKey(activeKey.privateKeyPem);
  const signature = crypto
    .sign(null, Buffer.from(signingInput, 'utf8'), privateKeyObj)
    .toString('base64url');
  return {
    version: versionPrefix,
    certId,
    kid: activeKey.kid,
    issuedAt,
    payloadSha256,
    payload,
    signature,
  };
}

function verifyCertificateWithJwks(cert, jwks) {
  if (!cert || typeof cert !== 'object') {
    return { valid: false, reason: 'INVALID_CERTIFICATE_OBJECT' };
  }
  const { version, certId, kid, issuedAt, payloadSha256, payload, signature } = cert;
  if (!version || !certId || !kid || !issuedAt || !payloadSha256 || !signature || !payload) {
    return { valid: false, reason: 'MISSING_CERTIFICATE_FIELDS' };
  }
  const keys = Array.isArray(jwks && jwks.keys) ? jwks.keys : [];
  const jwk = keys.find((k) => k.kid === kid);
  if (!jwk) {
    return { valid: false, reason: 'SIGNING_KEY_NOT_FOUND', kid };
  }
  const recomputed = sha256Hex(stableStringify(payload));
  if (recomputed !== payloadSha256) {
    return { valid: false, reason: 'PAYLOAD_HASH_MISMATCH', kid, certId };
  }
  try {
    const pubKeyObj = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    const signingInput = `${version}.${certId}.${payloadSha256}.${issuedAt}`;
    const ok = crypto.verify(
      null,
      Buffer.from(signingInput, 'utf8'),
      pubKeyObj,
      Buffer.from(signature, 'base64url')
    );
    if (!ok) {
      return { valid: false, reason: 'INVALID_ED25519_SIGNATURE', kid, certId };
    }
    return { valid: true, kid, certId, version, payloadSha256 };
  } catch (err) {
    return { valid: false, reason: `VERIFY_ERROR:${err.message}`, kid, certId };
  }
}

function hashSecret(secretValue) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(secretValue), salt, 32).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifySecret(secretValue, storedHash) {
  if (!storedHash || typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, expectedHex] = parts;
  const derived = crypto.scryptSync(String(secretValue), salt, 32);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function hashPin(pin) {
  return hashSecret(pin);
}

function verifyPin(pin, storedHash) {
  return verifySecret(pin, storedHash);
}

function ensurePortalSecret(state) {
  if (!state.portalHmacSecret) {
    state.portalHmacSecret = crypto.randomBytes(32).toString('hex');
  }
  return state.portalHmacSecret;
}

function signPortalToken(state, payload, ttlSeconds = 3600) {
  const secret = ensurePortalSecret(state);
  const nowSec = Math.floor(Date.now() / 1000);
  const jti = randomId('jti', 8);
  const body = {
    ...payload,
    jti,
    iat: nowSec,
    exp: nowSec + ttlSeconds,
  };
  const encoded = Buffer.from(stableStringify(body), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', secret)
    .update(`WFBP1.${encoded}`)
    .digest('base64url');
  return {
    token: `WFBP1.${encoded}.${sig}`,
    jti,
    expiresAt: new Date((nowSec + ttlSeconds) * 1000).toISOString(),
  };
}

function verifyPortalToken(state, token) {
  if (!token || typeof token !== 'string') {
    return { ok: false, code: 'TOKEN_MISSING', status: 401 };
  }
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'WFBP1') {
    return { ok: false, code: 'TOKEN_MALFORMED', status: 401 };
  }
  const secret = ensurePortalSecret(state);
  const [, encoded, sig] = parts;
  const expected = crypto
    .createHmac('sha256', secret)
    .update(`WFBP1.${encoded}`)
    .digest('base64url');
  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { ok: false, code: 'TOKEN_INVALID_SIGNATURE', status: 401 };
  }
  let payload;
  try {
    payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  } catch {
    return { ok: false, code: 'TOKEN_INVALID_JSON', status: 401 };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (!payload.exp || nowSec >= payload.exp) {
    return { ok: false, code: 'TOKEN_EXPIRED', status: 401 };
  }
  if (state.revokedJtis && state.revokedJtis[payload.jti]) {
    return { ok: false, code: 'TOKEN_REVOKED', status: 401 };
  }
  return { ok: true, payload };
}

function decodeIpv4MappedIpv6(host) {
  const clean = host.toLowerCase().replace(/^\[|\]$/g, '');
  const dottedMatch = clean.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (dottedMatch) return dottedMatch[1];
  const hexMatch = clean.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hexMatch) {
    const hi = parseInt(hexMatch[1], 16);
    const lo = parseInt(hexMatch[2], 16);
    return `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
  }
  return null;
}

function isPrivateOrReservedIpv4(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  const nums = parts.map((p) => Number(p));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = nums;
  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function validateOutboundUrl(rawUrl, options = {}) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return { ok: false, code: 'SSRF_INVALID_URL', error: 'Webhook URL is required.' };
  }
  const trimmed = rawUrl.trim();
  const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  if (!schemeMatch) {
    return { ok: false, code: 'SSRF_PROTOCOL_BLOCKED', error: 'URL must specify http or https scheme.' };
  }
  const scheme = schemeMatch[1].toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') {
    return { ok: false, code: 'SSRF_PROTOCOL_BLOCKED', error: `Blocked non-HTTP protocol: ${scheme}` };
  }

  const afterScheme = trimmed.slice(schemeMatch[0].length);
  if (!afterScheme.startsWith('//')) {
    return { ok: false, code: 'SSRF_INVALID_URL', error: 'HTTP URL must contain authority //host.' };
  }
  const authorityPart = afterScheme.slice(2).split(/[/?#]/)[0];
  if (!authorityPart) {
    return { ok: false, code: 'SSRF_INVALID_URL', error: 'Missing hostname in URL.' };
  }
  if (authorityPart.includes('@')) {
    return { ok: false, code: 'SSRF_CREDENTIALS_BLOCKED', error: 'Embedded credentials in outbound URL are forbidden.' };
  }

  let rawHost = authorityPart;
  if (rawHost.startsWith('[')) {
    const closeIdx = rawHost.indexOf(']');
    rawHost = closeIdx > 0 ? rawHost.slice(0, closeIdx + 1) : rawHost;
  } else {
    rawHost = rawHost.split(':')[0];
  }
  const rawHostLower = rawHost.toLowerCase();

  if (
    /^\d+$/.test(rawHostLower) ||
    /^0x[0-9a-f]+$/.test(rawHostLower) ||
    /^0[0-7]+\.\d+/.test(rawHostLower) ||
    /^\d+\.0x[0-9a-f]+/.test(rawHostLower)
  ) {
    return { ok: false, code: 'SSRF_NUMERIC_HOST_BLOCKED', error: `Obfuscated numeric hostname blocked: ${rawHost}` };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, code: 'SSRF_INVALID_URL', error: 'Malformed outbound URL.' };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, code: 'SSRF_CREDENTIALS_BLOCKED', error: 'Embedded credentials in outbound URL are forbidden.' };
  }

  const allowLocalhost = Boolean(options.allowLocalhost);
  const host = parsed.hostname.toLowerCase();
  const bareHost = host.replace(/^\[|\]$/g, '');

  if (allowLocalhost && (bareHost === '127.0.0.1' || bareHost === 'localhost' || bareHost === '::1')) {
    return { ok: true, url: parsed.toString(), host: bareHost };
  }

  if (
    bareHost === 'localhost' ||
    bareHost.endsWith('.localhost') ||
    bareHost.endsWith('.local') ||
    bareHost.endsWith('.internal') ||
    bareHost === 'metadata.google.internal' ||
    bareHost === 'metadata'
  ) {
    return { ok: false, code: 'SSRF_HOST_BLOCKED', error: `Blocked internal/metadata host: ${bareHost}` };
  }

  const mappedIpv4 = decodeIpv4MappedIpv6(bareHost);
  if (mappedIpv4) {
    if (mappedIpv4 === '169.254.169.254') {
      return { ok: false, code: 'SSRF_METADATA_BLOCKED', error: `Blocked IPv4-mapped metadata IP: ${bareHost}` };
    }
    if (isPrivateOrReservedIpv4(mappedIpv4)) {
      return { ok: false, code: 'SSRF_PRIVATE_IP_BLOCKED', error: `Blocked IPv4-mapped private IP: ${bareHost}` };
    }
  }

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(bareHost)) {
    if (bareHost === '169.254.169.254') {
      return { ok: false, code: 'SSRF_METADATA_BLOCKED', error: 'Cloud metadata IP 169.254.169.254 is blocked.' };
    }
    if (isPrivateOrReservedIpv4(bareHost)) {
      return { ok: false, code: 'SSRF_PRIVATE_IP_BLOCKED', error: `Private or reserved IPv4 blocked: ${bareHost}` };
    }
  }

  if (bareHost.includes(':')) {
    if (
      bareHost === '::1' ||
      bareHost === '::' ||
      bareHost.startsWith('fe80:') ||
      bareHost.startsWith('fc') ||
      bareHost.startsWith('fd') ||
      bareHost.startsWith('ff')
    ) {
      return { ok: false, code: 'SSRF_IPV6_BLOCKED', error: `Private/link-local/metadata IPv6 blocked: ${bareHost}` };
    }
  }

  return { ok: true, url: parsed.toString(), host: bareHost };
}

const SECRET_PATTERNS = [
  { name: 'AWS_ACCESS_KEY', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'STRIPE_KEY', regex: /\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z_]{16,99}\b/g },
  { name: 'GITHUB_TOKEN', regex: /\b(?:ghp|gho|ghu|ghs)_[0-9A-Za-z]{20,80}\b/g },
  { name: 'SLACK_TOKEN', regex: /\bxox[baprs]-[0-9A-Za-z-]{10,80}\b/g },
  { name: 'OPENAI_KEY', regex: /\bsk-(?:proj-|ant-)?[0-9A-Za-z_-]{20,100}\b/g },
  { name: 'BEARER_JWT', regex: /\bBearer\s+eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g },
  { name: 'DB_URI', regex: /\b(?:postgres|postgresql|mysql|mongodb|redis):\/\/[^:\s/]+:[^@\s/]+@[^\s]+/gi },
  { name: 'US_SSN', regex: /\b\d{3}-\d{2}-\d{4}\b/g },
  { name: 'ACCESS_KEY', regex: /\bWF-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}\b/g },
];

function scrubString(text) {
  if (typeof text !== 'string') return text;
  let out = text;
  for (const rule of SECRET_PATTERNS) {
    out = out.replace(rule.regex, `[REDACTED_${rule.name}]`);
  }
  return out;
}

function scrubSecrets(value, depth = 0) {
  if (depth > 12 || value === null || value === undefined) return value;
  if (typeof value === 'string') return scrubString(value);
  if (Array.isArray(value)) return value.map((item) => scrubSecrets(item, depth + 1));
  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (/^(?:ip|ipAddress|remoteAddress|xForwardedFor|userAgent|referer|accessKey|pin|passphrase)$/i.test(k)) {
        out[k] = '[STRIPPED_ZERO_KNOWLEDGE]';
      } else {
        out[k] = scrubSecrets(v, depth + 1);
      }
    }
    return out;
  }
  return value;
}

function stripReporterMetadata(rawText) {
  if (typeof rawText !== 'string') return { sanitizedText: '', strippedFields: [] };
  const strippedFields = [];
  let text = rawText;

  const headerLines = [
    { label: 'EXIF_GPS', regex: /^.*(?:GPSLatitude|GPSLongitude|ExifVersion|CameraModel)\s*[:=].*$/gim },
    { label: 'DOC_AUTHOR', regex: /^.*(?:Author|LastModifiedBy|CreatorTool|CompanyDeviceID)\s*[:=].*$/gim },
    { label: 'CLIENT_IP_HEADER', regex: /^.*(?:X-Forwarded-For|X-Real-IP|Client-IP|User-Agent)\s*[:=].*$/gim },
  ];
  for (const rule of headerLines) {
    if (rule.regex.test(text)) {
      strippedFields.push(rule.label);
      text = text.replace(rule.regex, `[METADATA_STRIPPED:${rule.label}]`);
    }
  }
  return { sanitizedText: text.trim(), strippedFields };
}

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function hasPrototypePollutionKeys(rawText) {
  if (typeof rawText !== 'string') return false;
  return /"(?:__proto__|constructor|prototype)"\s*:/.test(rawText);
}

function sanitizeObject(value, depth = 0) {
  if (depth > 20 || value === null || value === undefined) return value;
  if (Array.isArray(value)) return value.map((v) => sanitizeObject(v, depth + 1));
  if (typeof value === 'object') {
    const out = {};
    for (const key of Object.keys(value)) {
      if (FORBIDDEN_KEYS.has(key)) continue;
      out[key] = sanitizeObject(value[key], depth + 1);
    }
    return out;
  }
  return value;
}

function appendAudit(state, { actor, action, resourceType, resourceId, details = {} }) {
  if (!Array.isArray(state.auditLog)) state.auditLog = [];
  const prev = state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1] : null;
  const prevHash = prev ? prev.entryHash : '0'.repeat(64);
  const seq = state.auditLog.length + 1;
  const timestamp = new Date().toISOString();
  const scrubbedDetails = scrubSecrets(details);
  const actorStr = actorLabel(actor);
  const body = {
    seq,
    timestamp,
    actor: actorStr,
    action: String(action),
    resourceType: String(resourceType || 'system'),
    resourceId: String(resourceId || 'global'),
    details: scrubbedDetails,
    prevHash,
  };
  const entryHash = sha256Hex(stableStringify(body));
  const record = { ...body, entryHash };
  state.auditLog.push(record);
  return record;
}

function verifyAuditChain(state) {
  const entries = Array.isArray(state.auditLog) ? state.auditLog : [];
  let expectedPrev = '0'.repeat(64);
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if (entry.seq !== i + 1) {
      return { valid: false, total: entries.length, brokenAtSeq: i + 1, reason: 'SEQUENCE_GAP' };
    }
    if (entry.prevHash !== expectedPrev) {
      return { valid: false, total: entries.length, brokenAtSeq: entry.seq, reason: 'PREV_HASH_MISMATCH' };
    }
    const { entryHash, ...body } = entry;
    const recomputed = sha256Hex(stableStringify(body));
    if (recomputed !== entryHash) {
      return { valid: false, total: entries.length, brokenAtSeq: entry.seq, reason: 'ENTRY_HASH_TAMPERED' };
    }
    expectedPrev = entryHash;
  }
  return {
    valid: true,
    total: entries.length,
    headHash: expectedPrev,
  };
}

function csvCell(value) {
  let str = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function toUtf8BomCsv(headers, rows) {
  const lines = [headers.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvCell).join(','));
  }
  return Buffer.concat([
    Buffer.from([0xef, 0xbb, 0xbf]),
    Buffer.from(lines.join('\r\n') + '\r\n', 'utf8'),
  ]);
}

function escapeHtml(value) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

module.exports = {
  stableStringify,
  sha256Hex,
  randomId,
  actorLabel,
  generateAccessKey,
  normalizeAccessKey,
  generateEd25519KeyPair,
  ensureSigningKeys,
  rotateSigningKeys,
  getJwks,
  signCertificate,
  verifyCertificateWithJwks,
  hashSecret,
  verifySecret,
  hashPin,
  verifyPin,
  ensurePortalSecret,
  signPortalToken,
  verifyPortalToken,
  decodeIpv4MappedIpv6,
  validateOutboundUrl,
  scrubString,
  scrubSecrets,
  stripReporterMetadata,
  hasPrototypePollutionKeys,
  sanitizeObject,
  appendAudit,
  verifyAuditChain,
  csvCell,
  toUtf8BomCsv,
  escapeHtml,
};
