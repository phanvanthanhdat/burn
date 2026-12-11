import crypto from 'node:crypto';
import net from 'node:net';

/**
 * CCUSSecForge Cryptographic, Auth, Certificate (Ed25519 + JWKS),
 * Tamper-Evident SHA-256 Hash Chain, RFC 6238 TOTP/2FA & SSRF-Guard Security Engine.
 * Zero external dependencies — Node.js 18+ native crypto only.
 */

export function generateId(prefix = 'id') {
  return `${prefix}_${crypto.randomBytes(8).toString('hex')}`;
}

export function sha256Hex(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return crypto.createHash('sha256').update(buf).digest('hex');
}

export function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ba.length !== bb.length) {
    crypto.timingSafeEqual(ba, Buffer.alloc(ba.length));
    return false;
  }
  return crypto.timingSafeEqual(ba, bb);
}

/**
 * Deterministic canonical JSON serializer (recursively sorted keys, BigInt-safe).
 */
export function canonicalJson(value) {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'bigint') return JSON.stringify(value.toString());
  if (typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(',')}]`;
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function base64UrlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlDecode(str) {
  const padded = String(str).replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + '='.repeat(padLen), 'base64');
}

export function generateEd25519KeyRecord(kidPrefix = 'ccsf') {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicJwk = publicKey.export({ format: 'jwk' });
  const privatePem = privateKey.export({ format: 'pem', type: 'pkcs8' });
  const publicPem = publicKey.export({ format: 'pem', type: 'spki' });
  const kid = `${kidPrefix}-${crypto.randomBytes(4).toString('hex')}`;
  return {
    kid,
    alg: 'EdDSA',
    crv: 'Ed25519',
    createdAt: new Date().toISOString(),
    status: 'active',
    publicJwk: { ...publicJwk, kid, alg: 'EdDSA', use: 'sig' },
    publicPem,
    privatePem,
  };
}

/**
 * Issue compact Ed25519 cryptographic certificate:
 * Format: <CERT_PREFIX>.<b64url(canonicalPayload)>.<b64url(ed25519Sig)>
 * Supported prefixes: CCSC1, CCSG1, CCFW1, CCMV1, CCIN1, CCVN1, CCWV1, CCPA1, CCPT1
 */
export function signCertificate(prefix, payload, keyRecord) {
  const enriched = {
    certType: prefix,
    kid: keyRecord.kid,
    issuedAt: new Date().toISOString(),
    jti: generateId('jti'),
    ...payload,
  };
  const bodyB64 = base64UrlEncode(canonicalJson(enriched));
  const signingInput = `${prefix}.${bodyB64}`;
  const privateKey = crypto.createPrivateKey(keyRecord.privatePem);
  const sig = crypto.sign(null, Buffer.from(signingInput, 'utf8'), privateKey);
  const token = `${signingInput}.${base64UrlEncode(sig)}`;
  return {
    token,
    certType: prefix,
    kid: keyRecord.kid,
    jti: enriched.jti,
    issuedAt: enriched.issuedAt,
    payloadHash: sha256Hex(canonicalJson(enriched)),
    payload: enriched,
  };
}

/**
 * Offline Ed25519 verification against a JWKS keyset (array of key records or JWK objects).
 */
export function verifyCertificate(token, keyRecordsOrJwks, options = {}) {
  try {
    if (typeof token !== 'string') return { valid: false, error: 'Token must be a string' };
    const parts = token.trim().split('.');
    if (parts.length !== 3) return { valid: false, error: 'Malformed certificate structure' };
    const [prefix, bodyB64, sigB64] = parts;
    if (options.expectedPrefix && prefix !== options.expectedPrefix) {
      return { valid: false, error: `Expected prefix ${options.expectedPrefix}, got ${prefix}` };
    }
    const payloadJson = base64UrlDecode(bodyB64).toString('utf8');
    const payload = JSON.parse(payloadJson);
    const keys = Array.isArray(keyRecordsOrJwks)
      ? keyRecordsOrJwks
      : Array.isArray(keyRecordsOrJwks?.keys)
        ? keyRecordsOrJwks.keys
        : [];
    const matched = keys.find((k) => k.kid === payload.kid);
    if (!matched) {
      return { valid: false, error: `Unknown signing key kid=${payload.kid}` };
    }
    const pubKey = matched.publicPem
      ? crypto.createPublicKey(matched.publicPem)
      : crypto.createPublicKey({ key: matched.publicJwk || matched, format: 'jwk' });
    const signingInput = `${prefix}.${bodyB64}`;
    const sigBuf = base64UrlDecode(sigB64);
    const ok = crypto.verify(null, Buffer.from(signingInput, 'utf8'), pubKey, sigBuf);
    if (!ok) {
      return { valid: false, error: 'Cryptographic Ed25519 signature mismatch' };
    }
    if (payload.expiresAt && new Date(payload.expiresAt).getTime() < Date.now()) {
      return { valid: false, expired: true, error: 'Certificate has expired', payload };
    }
    if (options.revokedJtis && options.revokedJtis.has(payload.jti)) {
      return { valid: false, revoked: true, error: 'Certificate/session JTI has been revoked', payload };
    }
    return { valid: true, certType: prefix, kid: payload.kid, jti: payload.jti, payload };
  } catch (err) {
    return { valid: false, error: `Verification error: ${err.message}` };
  }
}

/**
 * RFC 6238 TOTP (HMAC-SHA1, 6-digit, 30s step) with +-1 window drift tolerance.
 */
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function generateTotpSecret(bytes = 20) {
  const raw = crypto.randomBytes(bytes);
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of raw) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(str) {
  const clean = String(str).toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function computeTotp(secretBase32, timeMs = Date.now(), stepSec = 30) {
  const key = base32Decode(secretBase32);
  const counter = Math.floor(timeMs / 1000 / stepSec);
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  buf.writeUInt32BE(counter >>> 0, 4);
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    (((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff)) %
    1000000;
  return String(code).padStart(6, '0');
}

export function verifyTotp(code, secretBase32, timeMs = Date.now(), windowSteps = 1) {
  if (!code || !secretBase32) return false;
  const clean = String(code).trim();
  if (!/^\d{6}$/.test(clean)) return false;
  for (let delta = -windowSteps; delta <= windowSteps; delta += 1) {
    const candidate = computeTotp(secretBase32, timeMs + delta * 30000, 30);
    if (timingSafeEqualStr(clean, candidate)) return true;
  }
  return false;
}

/**
 * Tamper-evident SHA-256 hash-chained audit ledger helpers.
 */
export const AUDIT_GENESIS_HASH = '0'.repeat(64);

export function createAuditEntry(prevHash, eventType, actor, resourceId, details = {}) {
  const entryCore = {
    id: generateId('aud'),
    timestamp: new Date().toISOString(),
    prevHash: prevHash || AUDIT_GENESIS_HASH,
    eventType,
    actor: actor || 'system',
    resourceId: resourceId || null,
    details,
  };
  const hash = sha256Hex(canonicalJson(entryCore));
  return { ...entryCore, hash };
}

export function verifyAuditChain(entries = []) {
  let expectedPrev = AUDIT_GENESIS_HASH;
  for (let i = 0; i < entries.length; i += 1) {
    const e = entries[i];
    if (e.prevHash !== expectedPrev) {
      return { valid: false, brokenAtIndex: i, reason: `prevHash mismatch at index ${i}` };
    }
    const { hash, ...core } = e;
    const recomputed = sha256Hex(canonicalJson(core));
    if (!timingSafeEqualStr(hash, recomputed)) {
      return { valid: false, brokenAtIndex: i, reason: `entry hash tampered at index ${i}` };
    }
    expectedPrev = hash;
  }
  return {
    valid: true,
    length: entries.length,
    headHash: entries.length ? entries[entries.length - 1].hash : AUDIT_GENESIS_HASH,
  };
}

/**
 * Password / PIN hashing using scrypt with per-secret random salt.
 */
export function hashPin(pin) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(pin), salt, 32).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

export function verifyPin(pin, storedHash) {
  if (typeof storedHash !== 'string' || !storedHash.startsWith('scrypt$')) return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3) return false;
  const [, salt, expectedHex] = parts;
  const derived = crypto.scryptSync(String(pin), salt, 32).toString('hex');
  return timingSafeEqualStr(derived, expectedHex);
}

/**
 * Strict SSRF Protection for Webhook Destinations.
 * Blocks loopback (IPv4/IPv6 including bracketed [::1]), RFC1918, CGNAT,
 * link-local / cloud metadata (169.254.169.254), multicast, IPv4-mapped IPv6,
 * and non-HTTP(S) schemes unless explicitly allowed for local testing.
 */
function isPrivateIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateIpv6(ipRaw) {
  const ip = ipRaw.replace(/^\[|\]$/g, '').toLowerCase();
  if (ip === '::' || ip === '::1' || ip === '0:0:0:0:0:0:0:1' || ip === '0:0:0:0:0:0:0:0') return true;
  if (ip.startsWith('fe80:') || ip.startsWith('fc') || ip.startsWith('fd') || ip.startsWith('ff')) return true;
  const mappedMatch = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mappedMatch) return isPrivateIpv4(mappedMatch[1]);
  if (ip.startsWith('::ffff:')) {
    const hexPart = ip.slice(7).split(':');
    if (hexPart.length === 2) {
      const hi = parseInt(hexPart[0], 16);
      const lo = parseInt(hexPart[1], 16);
      if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
        const ipv4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
        return isPrivateIpv4(ipv4);
      }
    }
    return true;
  }
  return false;
}

export function validateWebhookUrl(rawUrl, options = {}) {
  try {
    const u = new URL(String(rawUrl));
    if (u.protocol !== 'https:' && u.protocol !== 'http:') {
      return { valid: false, reason: 'Only http:// and https:// webhook URLs are allowed' };
    }
    if (u.username || u.password) {
      return { valid: false, reason: 'Embedded URL credentials are forbidden' };
    }
    const rawHost = u.hostname.toLowerCase();
    const unbracketed = rawHost.replace(/^\[|\]$/g, '');
    if (options.allowLoopbackForTest && (unbracketed === '127.0.0.1' || unbracketed === 'localhost' || unbracketed === '::1')) {
      return { valid: true, url: u.toString() };
    }
    if (
      unbracketed === 'localhost' ||
      unbracketed.endsWith('.localhost') ||
      unbracketed.endsWith('.local') ||
      unbracketed.endsWith('.internal') ||
      unbracketed === 'metadata.google.internal'
    ) {
      return { valid: false, reason: `SSRF blocked reserved/internal hostname: ${rawHost}` };
    }
    const ipVersion = net.isIP(unbracketed);
    if (ipVersion === 4 && isPrivateIpv4(unbracketed)) {
      return { valid: false, reason: `SSRF blocked private/loopback IPv4: ${unbracketed}` };
    }
    if (ipVersion === 6 && isPrivateIpv6(unbracketed)) {
      return { valid: false, reason: `SSRF blocked private/loopback IPv6: ${unbracketed}` };
    }
    return { valid: true, url: u.toString() };
  } catch (err) {
    return { valid: false, reason: `Invalid URL: ${err.message}` };
  }
}

/**
 * Sanitize untrusted Host header for OpenAPI / external URL rendering.
 */
export function sanitizeHostHeader(hostHeader, fallback = 'localhost:4136') {
  if (typeof hostHeader !== 'string') return fallback;
  const cleaned = hostHeader.trim();
  if (/^[a-zA-Z0-9.-]+(?::\d{1,5})?$/.test(cleaned) || /^\[[0-9a-fA-F:]+\](?::\d{1,5})?$/.test(cleaned)) {
    return cleaned;
  }
  return fallback;
}

/**
 * HTML escaping helper for printable dossiers and safe rendering.
 */
export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
