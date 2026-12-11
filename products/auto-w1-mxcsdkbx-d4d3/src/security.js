import crypto from 'node:crypto';
import net from 'node:net';

/**
 * LNGSecForge Cryptographic, Auth, Ed25519 Certificate + JWKS,
 * Tamper-Evident SHA-256 Hash Chain, RFC 6238 TOTP/2FA & SSRF-Guard Engine.
 * Zero external dependencies — Node.js 18+ native crypto only.
 */

export const CERT_PREFIXES = Object.freeze([
  'LNSC1', // Scope & Regulatory Classification Certificate
  'LNSG1', // Safety-PLC, SIGTTO SSL & Cryogenic Interlock Gate Certificate
  'LNFW1', // Signed Cryogenic Firmware OTA Certificate
  'LNCR1', // Cryogenic Physics, Tank Rollover & Methane Telemetry Certificate
  'LNIN1', // Cyber-Physical & LNG Release Incident Filing Certificate
  'LNVN1', // Cryogenic EPC / Loading-Arm OEM / Vendor Attestation Certificate
  'LNWV1', // Dual-Control 2FA Risk Waiver Certificate
  'LNPA1', // Executive Audit Pack Certificate
  'LNPT1', // Zero-Leakage Regulator / USCG / PHMSA / EU NRA Portal Token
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

export function generateEd25519KeyRecord(kidPrefix = 'lngsf') {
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
    const match = keys.find((k) => (k.kid || k.publicJwk?.kid) === payload.kid);
    if (!match) {
      return { valid: false, error: `Unknown signing key kid: ${payload.kid}` };
    }
    const pubKey = match.publicPem
      ? crypto.createPublicKey(match.publicPem)
      : crypto.createPublicKey({ key: match.publicJwk || match, format: 'jwk' });
    const signingInput = `${prefix}.${bodyB64}`;
    const sig = base64UrlDecode(sigB64);
    const verified = crypto.verify(null, Buffer.from(signingInput, 'utf8'), pubKey, sig);
    if (!verified) {
      return { valid: false, error: 'Invalid Ed25519 signature' };
    }
    if (payload.expiresAt && Date.now() > Date.parse(payload.expiresAt)) {
      return { valid: false, error: 'Certificate has expired', payload };
    }
    if (options.revokedJtis && payload.jti && options.revokedJtis.includes(payload.jti)) {
      return { valid: false, error: 'Certificate has been revoked', payload };
    }
    return {
      valid: true,
      certType: prefix,
      kid: payload.kid,
      jti: payload.jti,
      payload,
    };
  } catch (err) {
    return { valid: false, error: err.message || 'Certificate verification failed' };
  }
}

/**
 * RFC 4648 Base32 encode/decode for RFC 6238 TOTP.
 */
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buf) {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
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
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function generateTotpSecret() {
  return base32Encode(crypto.randomBytes(20));
}

export function computeTotp(secretBase32, timestampMs = Date.now(), stepSeconds = 30, digits = 6) {
  const key = base32Decode(secretBase32);
  const counter = BigInt(Math.floor(timestampMs / 1000 / stepSeconds));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(counter, 0);
  const hmac = crypto.createHmac('sha1', key).update(msg).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    (((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff)) %
    10 ** digits;
  return String(code).padStart(digits, '0');
}

export function verifyTotp(secretBase32, code, timestampMs = Date.now(), windowSteps = 1) {
  if (!secretBase32 || !code) return false;
  const normalized = String(code).replace(/\s+/g, '');
  if (!/^\d{6}$/.test(normalized)) return false;
  for (let delta = -windowSteps; delta <= windowSteps; delta += 1) {
    const candidate = computeTotp(secretBase32, timestampMs + delta * 30000);
    if (timingSafeEqualStr(normalized, candidate)) return true;
  }
  return false;
}

/**
 * PBKDF2-SHA256 PIN / Secret Hashing for Zero-Leakage Regulator Portal.
 */
export function hashPin(pin) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.pbkdf2Sync(String(pin), salt, 100000, 32, 'sha256').toString('hex');
  return `pbkdf2_sha256$100000$${salt}$${derived}`;
}

export function verifyPin(pin, storedHash) {
  if (typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2_sha256') return false;
  const iterations = Number(parts[1]);
  const salt = parts[2];
  const expected = parts[3];
  if (!Number.isFinite(iterations) || iterations < 1000) return false;
  const derived = crypto.pbkdf2Sync(String(pin), salt, iterations, 32, 'sha256').toString('hex');
  return timingSafeEqualStr(derived, expected);
}

/**
 * Tamper-Evident SHA-256 Append-Only Audit Hash Chain.
 */
export function appendAuditChain(chain, event) {
  const prevHash = chain.length > 0 ? chain[chain.length - 1].hash : '0'.repeat(64);
  const entry = {
    seq: chain.length + 1,
    id: generateId('aud'),
    timestamp: new Date().toISOString(),
    action: event.action,
    actor: event.actor || 'system',
    facilityId: event.facilityId || null,
    targetId: event.targetId || null,
    summary: event.summary || '',
    metadata: event.metadata || {},
    prevHash,
  };
  const hashInput = canonicalJson({
    seq: entry.seq,
    id: entry.id,
    timestamp: entry.timestamp,
    action: entry.action,
    actor: entry.actor,
    facilityId: entry.facilityId,
    targetId: entry.targetId,
    summary: entry.summary,
    metadata: entry.metadata,
    prevHash: entry.prevHash,
  });
  entry.hash = sha256Hex(hashInput);
  chain.push(entry);
  return entry;
}

export function verifyAuditChain(chain) {
  if (!Array.isArray(chain)) {
    return { intact: false, count: 0, brokenAt: 0, error: 'Audit chain is not an array' };
  }
  let expectedPrev = '0'.repeat(64);
  for (let i = 0; i < chain.length; i += 1) {
    const e = chain[i];
    if (e.seq !== i + 1 || e.prevHash !== expectedPrev) {
      return {
        intact: false,
        count: chain.length,
        brokenAt: i + 1,
        error: `Sequence or prevHash mismatch at seq ${i + 1}`,
      };
    }
    const hashInput = canonicalJson({
      seq: e.seq,
      id: e.id,
      timestamp: e.timestamp,
      action: e.action,
      actor: e.actor,
      facilityId: e.facilityId,
      targetId: e.targetId,
      summary: e.summary,
      metadata: e.metadata,
      prevHash: e.prevHash,
    });
    const recomputed = sha256Hex(hashInput);
    if (!timingSafeEqualStr(recomputed, String(e.hash || ''))) {
      return {
        intact: false,
        count: chain.length,
        brokenAt: i + 1,
        error: `Hash tamper detected at seq ${i + 1}`,
      };
    }
    expectedPrev = e.hash;
  }
  return {
    intact: true,
    count: chain.length,
    headHash: chain.length > 0 ? chain[chain.length - 1].hash : '0'.repeat(64),
  };
}

/**
 * Strict SSRF Guard blocking private, loopback, link-local, metadata,
 * IPv4-mapped IPv6 (::ffff:127.0.0.1), bracketed IPv6 ([::1]), ULA (fc00::/7),
 * and non-HTTP(S) URLs.
 */
function isPrivateIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // link-local / cloud metadata 169.254.169.254
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a >= 224) return true; // multicast / reserved
  return false;
}

function isPrivateIpv6(rawIp) {
  const ip = rawIp.toLowerCase().replace(/^\[|\]$/g, '');
  if (ip === '::1' || ip === '::' || ip === '0:0:0:0:0:0:0:1' || ip === '0:0:0:0:0:0:0:0') {
    return true;
  }
  if (ip.startsWith('::ffff:')) {
    const mapped = ip.slice('::ffff:'.length);
    if (net.isIPv4(mapped)) return isPrivateIpv4(mapped);
    // Hex-encoded IPv4 mapped form e.g. ::ffff:7f00:1
    const hexParts = mapped.split(':');
    if (hexParts.length === 2) {
      const hi = parseInt(hexParts[0], 16);
      const lo = parseInt(hexParts[1], 16);
      if (Number.isFinite(hi) && Number.isFinite(lo)) {
        const ipv4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
        return isPrivateIpv4(ipv4);
      }
    }
    return true;
  }
  if (ip.startsWith('fc') || ip.startsWith('fd')) return true; // ULA fc00::/7
  if (/^fe[89ab]/i.test(ip)) return true; // link-local fe80::/10
  if (ip.startsWith('ff')) return true; // multicast
  return false;
}

export function validateWebhookUrl(rawUrl, options = {}) {
  try {
    const parsed = new URL(String(rawUrl));
    if (parsed.protocol !== 'https:' && !(options.allowHttp && parsed.protocol === 'http:')) {
      return { valid: false, error: 'Webhook URL must use HTTPS' };
    }
    if (parsed.username || parsed.password) {
      return { valid: false, error: 'Webhook URL must not embed credentials' };
    }
    const hostRaw = parsed.hostname.toLowerCase();
    const host = hostRaw.replace(/^\[|\]$/g, '');
    if (
      !host ||
      host === 'localhost' ||
      host.endsWith('.localhost') ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host === 'metadata.google.internal'
    ) {
      return { valid: false, error: `SSRF blocked hostname: ${hostRaw}` };
    }
    if (net.isIPv4(host)) {
      if (isPrivateIpv4(host)) {
        return { valid: false, error: `SSRF blocked private/loopback IPv4: ${host}` };
      }
    } else if (net.isIPv6(host)) {
      if (isPrivateIpv6(host)) {
        return { valid: false, error: `SSRF blocked private/loopback IPv6: ${hostRaw}` };
      }
    } else if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) {
      return { valid: false, error: `SSRF blocked obfuscated numeric host: ${host}` };
    }
    return { valid: true, url: parsed.toString(), hostname: host };
  } catch {
    return { valid: false, error: 'Invalid webhook URL syntax' };
  }
}

/**
 * Sanitize HTTP Host header to prevent Host Header Injection in OpenAPI / Dossier links.
 */
export function sanitizeHostHeader(hostHeader, fallback = 'localhost:4132') {
  if (typeof hostHeader !== 'string') return fallback;
  const trimmed = hostHeader.trim();
  if (/^[a-zA-Z0-9.-]+(:\d{1,5})?$/.test(trimmed)) {
    return trimmed;
  }
  return fallback;
}

export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * OWASP CSV Formula Injection Neutralization:
 * Prefixes cells starting with =, +, -, @, \t, \r (even after leading spaces) with a single quote.
 */
export function csvEscape(value) {
  let s = String(value ?? '');
  if (/^[\s]*[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}
