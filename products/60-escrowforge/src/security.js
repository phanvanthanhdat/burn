'use strict';

const crypto = require('crypto');
const net = require('net');

const ROLES = Object.freeze([
  'admin',
  'escrow_agent',
  'depositor',
  'verifier',
  'legal',
  'observer',
]);

const ROLE_PREFIX = Object.freeze({
  admin: 'es_adm_',
  escrow_agent: 'es_agt_',
  depositor: 'es_dep_',
  verifier: 'es_ver_',
  legal: 'es_leg_',
  observer: 'es_obs_',
});

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function randomId(prefix = 'id', bytes = 8) {
  return `${prefix}_${crypto.randomBytes(bytes).toString('hex')}`;
}

function sha256Hex(input) {
  return crypto.createHash('sha256').update(Buffer.isBuffer(input) ? input : String(input)).digest('hex');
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

// --- Zero-ReDoS Bounded Secret Scanner & Scrubber ---
const SECRET_PATTERNS = [
  { name: 'aws_access_key', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'stripe_secret', regex: /\bsk_(?:live|test)_[0-9a-zA-Z_]{16,99}\b/g },
  { name: 'github_pat', regex: /\bgh[pousr]_[0-9a-zA-Z]{20,80}\b/g },
  { name: 'slack_token', regex: /\bxox[baprs]-[0-9a-zA-Z-]{12,80}\b/g },
  { name: 'bearer_jwt', regex: /\bBearer\s+[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b/gi },
  { name: 'db_uri_creds', regex: /\b(?:postgres|postgresql|mysql|mongodb|redis):\/\/[^:\s/@]+:[^@\s]+@[^\s]+/gi },
  { name: 'private_key_pem', regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{10,4000}?-----END [A-Z ]*PRIVATE KEY-----/g },
];

function scanSecretsInText(text) {
  const str = String(text || '');
  const findings = [];
  for (const pat of SECRET_PATTERNS) {
    pat.regex.lastIndex = 0;
    let match;
    while ((match = pat.regex.exec(str)) !== null) {
      findings.push({
        type: pat.name,
        index: match.index,
        fingerprint: sha256Hex(match[0]).slice(0, 12),
      });
      if (findings.length >= 100) break;
    }
    if (findings.length >= 100) break;
  }
  return findings;
}

function scrubSecretsDeep(value) {
  let redactedCount = 0;
  const matchedTypes = new Set();

  function walk(node, depth) {
    if (depth > 20 || node === null || node === undefined) return node;
    if (typeof node === 'string') {
      let out = node;
      for (const pat of SECRET_PATTERNS) {
        pat.regex.lastIndex = 0;
        out = out.replace(pat.regex, () => {
          redactedCount += 1;
          matchedTypes.add(pat.name);
          return `[REDACTED_${pat.name.toUpperCase()}]`;
        });
      }
      return out;
    }
    if (Array.isArray(node)) {
      return node.map((item) => walk(item, depth + 1));
    }
    if (typeof node === 'object') {
      const obj = {};
      for (const [k, v] of Object.entries(node)) {
        if (FORBIDDEN_KEYS.has(k)) continue;
        obj[k] = walk(v, depth + 1);
      }
      return obj;
    }
    return node;
  }

  const sanitized = walk(value, 0);
  return {
    sanitized,
    redactedCount,
    matchedTypes: Array.from(matchedTypes),
  };
}

// --- Ed25519 Signing & Dual-Key JWKS ---
function generateSigningKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubJwk = publicKey.export({ format: 'jwk' });
  const privPem = privateKey.export({ format: 'pem', type: 'pkcs8' });
  const pubPem = publicKey.export({ format: 'pem', type: 'spki' });
  const kid = `esk_${crypto.randomBytes(6).toString('hex')}`;
  return {
    kid,
    alg: 'EdDSA',
    createdAt: new Date().toISOString(),
    publicJwk: {
      kty: pubJwk.kty,
      crv: pubJwk.crv,
      x: pubJwk.x,
      kid,
      use: 'sig',
      alg: 'EdDSA',
    },
    publicPem: pubPem,
    privatePem: privPem,
  };
}

function signCertificate(certType, payload, signingKey) {
  const issuedAt = new Date().toISOString();
  const certId = randomId(certType.toLowerCase(), 6);
  const body = sanitizeObject({
    certType,
    certId,
    issuedAt,
    kid: signingKey.kid,
    payload,
  });
  const canonical = canonicalJson(body);
  const payloadSha256 = sha256Hex(canonical);
  const sigBuf = crypto.sign(null, Buffer.from(canonical, 'utf8'), signingKey.privatePem);
  return {
    ...body,
    payloadSha256,
    signature: sigBuf.toString('base64url'),
    alg: 'EdDSA',
  };
}

function verifyCertificateWithJwks(cert, jwks) {
  if (!cert || typeof cert !== 'object' || !cert.signature || !cert.kid || !cert.certType) {
    return { valid: false, error: 'MALFORMED_CERTIFICATE' };
  }
  const keys = Array.isArray(jwks && jwks.keys) ? jwks.keys : [];
  const jwk = keys.find((k) => k && k.kid === cert.kid);
  if (!jwk) {
    return { valid: false, error: 'UNKNOWN_SIGNING_KEY_ID' };
  }
  const body = sanitizeObject({
    certType: cert.certType,
    certId: cert.certId,
    issuedAt: cert.issuedAt,
    kid: cert.kid,
    payload: cert.payload,
  });
  const canonical = canonicalJson(body);
  const expectedSha = sha256Hex(canonical);
  if (cert.payloadSha256 && !safeTimingEqual(cert.payloadSha256, expectedSha)) {
    return { valid: false, error: 'PAYLOAD_HASH_MISMATCH' };
  }
  try {
    const keyObj = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    const ok = crypto.verify(
      null,
      Buffer.from(canonical, 'utf8'),
      keyObj,
      Buffer.from(String(cert.signature), 'base64url')
    );
    return ok ? { valid: true, kid: cert.kid, certType: cert.certType } : { valid: false, error: 'INVALID_SIGNATURE' };
  } catch (err) {
    return { valid: false, error: `VERIFY_ERROR: ${err.message}` };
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
  const [, salt, expectedHex] = parts;
  const derived = crypto.scryptSync(String(pin || ''), salt, 32).toString('hex');
  return safeTimingEqual(derived, expectedHex);
}

// --- Beneficiary Continuity Portal HMAC-SHA256 Token (ESBP1) ---
function signPortalToken(claims, secret) {
  const jti = claims.jti || randomId('jti', 8);
  const nowSec = Math.floor(Date.now() / 1000);
  const expSec = claims.exp || nowSec + 7200;
  const payload = sanitizeObject({
    typ: 'ESBP1',
    jti,
    iat: nowSec,
    exp: expSec,
    portalId: claims.portalId,
    slug: claims.slug,
    agreementId: claims.agreementId,
    beneficiaryId: claims.beneficiaryId,
  });
  const encoded = Buffer.from(canonicalJson(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', String(secret)).update(`ESBP1.${encoded}`).digest('base64url');
  return { token: `ESBP1.${encoded}.${sig}`, jti, exp: expSec };
}

function verifyPortalToken(token, secret, revokedSet = new Set()) {
  if (!token || typeof token !== 'string') {
    return { valid: false, code: 'MISSING_PORTAL_TOKEN' };
  }
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'ESBP1') {
    return { valid: false, code: 'INVALID_PORTAL_TOKEN' };
  }
  const [prefix, encoded, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', String(secret)).update(`${prefix}.${encoded}`).digest('base64url');
  if (!safeTimingEqual(sig, expectedSig)) {
    return { valid: false, code: 'INVALID_PORTAL_SIGNATURE' };
  }
  let claims;
  try {
    claims = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  } catch (_) {
    return { valid: false, code: 'CORRUPT_PORTAL_TOKEN' };
  }
  if (revokedSet && revokedSet.has(claims.jti)) {
    return { valid: false, code: 'TOKEN_REVOKED' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (!claims.exp || nowSec > claims.exp) {
    return { valid: false, code: 'TOKEN_EXPIRED' };
  }
  return { valid: true, claims };
}

// --- API Key Helpers ---
function generateApiKey(role) {
  if (!ROLE_PREFIX[role]) {
    throw new Error(`Invalid role: ${role}`);
  }
  const raw = `${ROLE_PREFIX[role]}${crypto.randomBytes(20).toString('hex')}`;
  return {
    rawKey: raw,
    keyHash: sha256Hex(raw),
    keyPrefix: raw.slice(0, 14),
  };
}

function actorLabel(actor) {
  if (!actor) return 'system';
  if (typeof actor === 'string') return actor;
  return actor.actorId || actor.name || actor.email || actor.keyId || actor.role || 'unknown';
}

// --- Hardened SSRF Guard ---
function decodeIpv4MappedIpv6(host) {
  const lower = host.toLowerCase().replace(/^\[|\]$/g, '');
  const dotted = lower.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (dotted) return dotted[1];
  const hex = lower.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hex) {
    const hi = parseInt(hex[1], 16);
    const lo = parseInt(hex[2], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  return null;
}

function isPrivateOrBlockedIpv4(ip) {
  const parts = ip.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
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

function isPrivateOrBlockedIpv6(host) {
  const clean = host.toLowerCase().replace(/^\[|\]$/g, '');
  if (clean === '::1' || clean === '::' || clean === '0:0:0:0:0:0:0:1') return true;
  if (clean.startsWith('fe80:') || clean.startsWith('fc') || clean.startsWith('fd')) return true;
  const mapped = decodeIpv4MappedIpv6(clean);
  if (mapped && isPrivateOrBlockedIpv4(mapped)) return true;
  return false;
}

function validateOutboundUrl(rawUrl, { allowLocalhost = false } = {}) {
  const str = String(rawUrl || '').trim();
  if (!str) {
    return { valid: false, code: 'SSRF_EMPTY_URL', reason: 'Webhook URL is required' };
  }
  if (!/^https?:\/\//i.test(str)) {
    return { valid: false, code: 'SSRF_SCHEME_BLOCKED', reason: 'Only http:// and https:// URLs are allowed' };
  }

  const authorityMatch = str.match(/^https?:\/\/([^/?#]+)/i);
  if (!authorityMatch) {
    return { valid: false, code: 'SSRF_MALFORMED_URL', reason: 'Malformed URL authority' };
  }
  const rawAuthority = authorityMatch[1];
  if (rawAuthority.includes('@')) {
    return { valid: false, code: 'SSRF_CREDENTIALS_BLOCKED', reason: 'Embedded URL credentials are forbidden' };
  }
  const rawHostOnly = rawAuthority.startsWith('[')
    ? rawAuthority.slice(0, rawAuthority.indexOf(']') + 1)
    : rawAuthority.split(':')[0];

  if (!rawHostOnly.startsWith('[')) {
    if (/^\d+$/.test(rawHostOnly) || /^0x[0-9a-f]+$/i.test(rawHostOnly)) {
      return { valid: false, code: 'SSRF_NUMERIC_HOST_BLOCKED', reason: 'Decimal or hex integer hostnames are forbidden' };
    }
    const labels = rawHostOnly.split('.');
    if (
      labels.length === 4 &&
      labels.every((l) => /^(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(l)) &&
      labels.some((l) => /^0x/i.test(l) || (l.length > 1 && l.startsWith('0')))
    ) {
      return { valid: false, code: 'SSRF_NUMERIC_HOST_BLOCKED', reason: 'Octal or hex dotted IP notation is forbidden' };
    }
  }

  let parsed;
  try {
    parsed = new URL(str);
  } catch (_) {
    return { valid: false, code: 'SSRF_MALFORMED_URL', reason: 'Invalid URL syntax' };
  }

  if (parsed.username || parsed.password) {
    return { valid: false, code: 'SSRF_CREDENTIALS_BLOCKED', reason: 'Embedded URL credentials are forbidden' };
  }

  const host = parsed.hostname.toLowerCase();
  const bareHost = host.replace(/^\[|\]$/g, '');

  if (
    bareHost === 'metadata.google.internal' ||
    bareHost === 'metadata.goog' ||
    bareHost === 'instance-data' ||
    bareHost === '169.254.169.254' ||
    bareHost === 'fd00:ec2::254'
  ) {
    return { valid: false, code: 'SSRF_METADATA_BLOCKED', reason: 'Cloud metadata endpoints are blocked' };
  }

  const mappedV4 = decodeIpv4MappedIpv6(bareHost);
  if (mappedV4) {
    if (mappedV4 === '169.254.169.254') {
      return { valid: false, code: 'SSRF_METADATA_BLOCKED', reason: 'IPv4-mapped metadata endpoint blocked' };
    }
    if (allowLocalhost && mappedV4 === '127.0.0.1') {
      return { valid: true, url: parsed.toString() };
    }
    if (isPrivateOrBlockedIpv4(mappedV4)) {
      return { valid: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: 'IPv4-mapped private IP blocked' };
    }
  }

  const isLocal = bareHost === 'localhost' || bareHost === '127.0.0.1' || bareHost === '::1';
  if (isLocal) {
    if (allowLocalhost) {
      return { valid: true, url: parsed.toString() };
    }
    return { valid: false, code: 'SSRF_LOOPBACK_BLOCKED', reason: 'Loopback addresses are blocked' };
  }

  if (bareHost.endsWith('.local') || bareHost.endsWith('.internal')) {
    return { valid: false, code: 'SSRF_INTERNAL_HOST_BLOCKED', reason: 'Internal hostnames are blocked' };
  }

  const ipVersion = net.isIP(bareHost);
  if (ipVersion === 4 && isPrivateOrBlockedIpv4(bareHost)) {
    return { valid: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: 'Private or reserved IPv4 range blocked' };
  }
  if (ipVersion === 6 && isPrivateOrBlockedIpv6(bareHost)) {
    return { valid: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: 'Private or reserved IPv6 range blocked' };
  }

  return { valid: true, url: parsed.toString() };
}

// --- Dual-Secret Webhook HMAC ---
function signWebhookPayload(rawBody, timestampSec, secret, previousSecret = null) {
  const ts = String(timestampSec);
  const sig1 = crypto.createHmac('sha256', String(secret)).update(`${ts}.${rawBody}`).digest('hex');
  const parts = [`t=${ts}`, `v1=${sig1}`];
  if (previousSecret) {
    const sigPrev = crypto.createHmac('sha256', String(previousSecret)).update(`${ts}.${rawBody}`).digest('hex');
    parts.push(`v1_prev=${sigPrev}`);
  }
  return parts.join(',');
}

function verifyWebhookSignature(rawBody, signatureHeader, secret, { previousSecret = null, toleranceSeconds = 300 } = {}) {
  if (!signatureHeader || typeof signatureHeader !== 'string') {
    return { valid: false, error: 'MISSING_SIGNATURE_HEADER' };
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
    return { valid: false, error: 'INVALID_TIMESTAMP' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > toleranceSeconds) {
    return { valid: false, error: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody || '');
  const candidates = [map.v1, map.v1_prev].filter(Boolean);
  const secrets = [secret, previousSecret].filter(Boolean);
  for (const sec of secrets) {
    const expected = crypto.createHmac('sha256', String(sec)).update(`${ts}.${bodyStr}`).digest('hex');
    for (const cand of candidates) {
      if (safeTimingEqual(cand, expected)) {
        return { valid: true, timestamp: ts };
      }
    }
  }
  return { valid: false, error: 'SIGNATURE_MISMATCH' };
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
  scanSecretsInText,
  scrubSecretsDeep,
  generateSigningKeyPair,
  signCertificate,
  verifyCertificateWithJwks,
  hashPin,
  verifyPin,
  signPortalToken,
  verifyPortalToken,
  generateApiKey,
  actorLabel,
  decodeIpv4MappedIpv6,
  validateOutboundUrl,
  signWebhookPayload,
  verifyWebhookSignature,
};
