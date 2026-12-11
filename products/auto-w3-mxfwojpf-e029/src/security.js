import crypto from 'node:crypto';
import net from 'node:net';

/**
 * PQCForge Cryptographic, Auth, Ed25519 Certificate + JWKS,
 * Tamper-Evident SHA-256 Hash Chain, RFC 6238 TOTP/2FA & SSRF-Guard Engine.
 * Zero external dependencies — Node.js 18+ native crypto only.
 */

export const CERT_PREFIXES = Object.freeze([
  'PQSC1', // Regulatory Scope & CNSA 2.0 / NIST IR 8547 / EU PQC Roadmap Certificate
  'PQGT1', // 5-Hard-Block PQC & Crypto-Agility Release Gate Certificate
  'PQFW1', // Signed PQC Artifact / Firmware (ML-DSA / SLH-DSA) Gate Certificate
  'PQCB1', // CycloneDX 1.6 CBOM & Mosca HNDL Risk Assessment Certificate
  'PQIN1', // Cryptographic Incident & Key-Compromise Filing Certificate
  'PQVN1', // Vendor / HSM / SaaS Subprocessor PQC Readiness Certificate
  'PQWV1', // Dual-Control 2FA Risk Waiver Certificate
  'PQPA1', // Executive PQC Audit Pack Certificate
  'PQPT1', // Zero-Leakage Auditor / Regulator / Customer CISO Portal Token
]);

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

export function generateEd25519KeyRecord(kidPrefix = 'pqcsf') {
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
    if (parts.length !== 3) return { valid: false, error: 'Malformed certificate token format' };
    const [prefix, bodyB64, sigB64] = parts;
    if (!CERT_PREFIXES.includes(prefix)) {
      return { valid: false, error: `Unknown certificate prefix: ${prefix}` };
    }
    if (options.expectedPrefix && prefix !== options.expectedPrefix) {
      return { valid: false, error: `Expected prefix ${options.expectedPrefix}, got ${prefix}` };
    }
    const payload = JSON.parse(base64UrlDecode(bodyB64).toString('utf8'));
    if (payload.certType !== prefix) {
      return { valid: false, error: 'Certificate prefix mismatch in payload' };
    }
    if (options.revokedJtis && options.revokedJtis.includes(payload.jti)) {
      return { valid: false, error: 'Certificate/Portal token has been revoked (JTI)' };
    }
    if (payload.expiresAt && new Date(payload.expiresAt).getTime() < Date.now()) {
      return { valid: false, error: 'Certificate/Portal token expired' };
    }

    const keys = Array.isArray(keyRecordsOrJwks)
      ? keyRecordsOrJwks
      : Array.isArray(keyRecordsOrJwks?.keys)
        ? keyRecordsOrJwks.keys
        : [];
    const matched = keys.find((k) => (k.kid || k.publicJwk?.kid) === payload.kid);
    if (!matched) {
      return { valid: false, error: `Signing key ${payload.kid} not found in JWKS` };
    }

    const publicKey = matched.publicPem
      ? crypto.createPublicKey(matched.publicPem)
      : crypto.createPublicKey({ key: matched.publicJwk || matched, format: 'jwk' });

    const signingInput = `${prefix}.${bodyB64}`;
    const sigBuf = base64UrlDecode(sigB64);
    const verified = crypto.verify(null, Buffer.from(signingInput, 'utf8'), publicKey, sigBuf);
    if (!verified) {
      return { valid: false, error: 'Ed25519 signature verification failed' };
    }
    return {
      valid: true,
      certType: prefix,
      kid: payload.kid,
      jti: payload.jti,
      payload,
    };
  } catch (err) {
    return { valid: false, error: err?.message || 'Verification error' };
  }
}

/**
 * Append tamper-evident SHA-256 hash-chained audit entry.
 */
export function appendAuditEntry(auditChain, actor, action, resourceType, resourceId, details = {}) {
  const prevHash = auditChain.length > 0 ? auditChain[auditChain.length - 1].hash : '0'.repeat(64);
  const seq = auditChain.length + 1;
  const timestamp = new Date().toISOString();
  const body = {
    seq,
    timestamp,
    actor,
    action,
    resourceType,
    resourceId,
    details,
    prevHash,
  };
  const hash = sha256Hex(canonicalJson(body));
  const entry = { ...body, hash };
  auditChain.push(entry);
  return entry;
}

export function verifyAuditChain(auditChain) {
  if (!Array.isArray(auditChain)) return { valid: false, brokenAt: 0, count: 0 };
  let expectedPrev = '0'.repeat(64);
  for (let i = 0; i < auditChain.length; i += 1) {
    const entry = auditChain[i];
    if (entry.prevHash !== expectedPrev) {
      return { valid: false, brokenAt: i, count: auditChain.length, reason: 'prevHash mismatch' };
    }
    const { hash, ...rest } = entry;
    const recomputed = sha256Hex(canonicalJson(rest));
    if (recomputed !== hash) {
      return { valid: false, brokenAt: i, count: auditChain.length, reason: 'hash mismatch' };
    }
    expectedPrev = hash;
  }
  return { valid: true, count: auditChain.length, headHash: expectedPrev };
}

/**
 * RFC 6238 TOTP (SHA-1, 6-digit, 30-second window) with Base32 secret decoding.
 */
export function decodeBase32(base32Str) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const cleaned = String(base32Str || '')
    .toUpperCase()
    .replace(/=+$/g, '')
    .replace(/\s+/g, '');
  let bits = '';
  for (const ch of cleaned) {
    const idx = alphabet.indexOf(ch);
    if (idx === -1) continue;
    bits += idx.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  return Buffer.from(bytes);
}

export function computeTotp(base32Secret, timestampMs = Date.now(), stepSec = 30) {
  const key = decodeBase32(base32Secret);
  const counter = Math.floor(timestampMs / 1000 / stepSec);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(code % 1_000_000).padStart(6, '0');
}

export function verifyTotp(token, base32Secret, windowSteps = 1, timestampMs = Date.now()) {
  const clean = String(token || '').trim();
  if (!/^\d{6}$/.test(clean)) return false;
  for (let offset = -windowSteps; offset <= windowSteps; offset += 1) {
    const candidate = computeTotp(base32Secret, timestampMs + offset * 30_000);
    if (timingSafeEqualStr(clean, candidate)) return true;
  }
  return false;
}

/**
 * SSRF Hardening: blocks loopback, private RFC1918/RFC4193, link-local metadata,
 * IPv6 mapped loopback (::ffff:127.0.0.1, ::1), and internal suffixes.
 */
export function isPrivateOrReservedIp(rawHost) {
  const host = String(rawHost || '').replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  if (!host) return true;
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) {
    return true;
  }

  // Handle IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1 or ::ffff:7f00:1
  if (host.startsWith('::ffff:')) {
    const tail = host.slice(7);
    if (net.isIPv4(tail)) {
      return isPrivateOrReservedIp(tail);
    }
    const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(tail);
    if (hexMatch) {
      const hi = parseInt(hexMatch[1], 16);
      const lo = parseInt(hexMatch[2], 16);
      const v4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
      return isPrivateOrReservedIp(v4);
    }
  }

  const ipType = net.isIP(host);
  if (ipType === 4) {
    const parts = host.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (ipType === 6) {
    if (host === '::' || host === '::1') return true;
    if (host.startsWith('fc') || host.startsWith('fd')) return true; // ULA fc00::/7
    if (/^fe[89ab][0-9a-f]/.test(host) || host.startsWith('fe80')) return true; // Link-local fe80::/10
    if (host.startsWith('ff')) return true; // Multicast
    return false;
  }
  return false;
}

export function validateWebhookUrl(rawUrl) {
  try {
    const parsed = new URL(String(rawUrl || ''));
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return { valid: false, error: 'Only http/https webhook URLs are allowed' };
    }
    if (parsed.username || parsed.password) {
      return { valid: false, error: 'Embedded credentials in webhook URL are forbidden' };
    }
    if (isPrivateOrReservedIp(parsed.hostname)) {
      return { valid: false, error: `SSRF blocked: private/loopback/reserved host (${parsed.hostname})` };
    }
    return { valid: true, url: parsed.toString(), hostname: parsed.hostname };
  } catch {
    return { valid: false, error: 'Invalid webhook URL syntax' };
  }
}

/**
 * Host header sanitization for OpenAPI / external URL generation.
 */
export function sanitizeHostHeader(hostHeader, fallback = '127.0.0.1:4135') {
  const raw = String(hostHeader || '').trim();
  if (!raw || raw.length > 253) return fallback;
  if (/[^a-zA-Z0-9.\-:[\]]/.test(raw)) return fallback;
  return raw;
}

/**
 * OWASP CSV Injection Neutralizer (guards =, +, -, @, tab, CR).
 */
export function csvEscape(value) {
  let str = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function hashPin(pin, salt = crypto.randomBytes(16).toString('hex')) {
  const digest = crypto.scryptSync(String(pin), salt, 32).toString('hex');
  return `${salt}:${digest}`;
}

export function verifyPin(pin, storedHash) {
  const [salt, expected] = String(storedHash || '').split(':');
  if (!salt || !expected) return false;
  const actual = crypto.scryptSync(String(pin), salt, 32).toString('hex');
  return timingSafeEqualStr(actual, expected);
}
