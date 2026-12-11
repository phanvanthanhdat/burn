import crypto from 'node:crypto';
import net from 'node:net';
import dns from 'node:dns/promises';

export const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export const ROLE_PERMISSIONS = {
  ADMIN: new Set(['*']),
  UAS_CISO: new Set([
    'overview:read',
    'fleets:read',
    'fleets:write',
    'fleets:certify',
    'missions:read',
    'missions:write',
    'controls:read',
    'controls:write',
    'gates:read',
    'gates:write',
    'gates:approve',
    'firmware:read',
    'firmware:write',
    'firmware:approve',
    'telemetry:read',
    'telemetry:write',
    'incidents:read',
    'incidents:write',
    'incidents:close',
    'vendors:read',
    'vendors:write',
    'vendors:approve',
    'waivers:read',
    'waivers:write',
    'waivers:approve',
    'governance:freeze',
    'vault:read',
    'vault:write',
    'vault:decrypt',
    'vault:rotate',
    'vault:hold',
    'vault:shred',
    'portal:admin',
    'webhooks:read',
    'webhooks:write',
    'exports:read',
    'audit:read',
    'keys:rotate',
    'certificates:revoke',
  ]),
  CHIEF_PILOT: new Set([
    'overview:read',
    'fleets:read',
    'fleets:write',
    'fleets:certify',
    'missions:read',
    'missions:write',
    'controls:read',
    'controls:write',
    'gates:read',
    'gates:write',
    'gates:approve',
    'firmware:read',
    'firmware:approve',
    'telemetry:read',
    'telemetry:write',
    'incidents:read',
    'incidents:write',
    'incidents:close',
    'vendors:read',
    'waivers:read',
    'waivers:write',
    'governance:freeze',
    'vault:read',
    'vault:write',
    'portal:admin',
    'exports:read',
    'audit:read',
  ]),
  AVIONICS_ENGINEER: new Set([
    'overview:read',
    'fleets:read',
    'fleets:write',
    'missions:read',
    'missions:write',
    'controls:read',
    'controls:write',
    'gates:read',
    'gates:write',
    'firmware:read',
    'firmware:write',
    'telemetry:read',
    'telemetry:write',
    'incidents:read',
    'incidents:write',
    'vendors:read',
    'vendors:write',
    'waivers:read',
    'waivers:write',
    'vault:read',
    'vault:write',
    'exports:read',
    'audit:read',
  ]),
  COMPLIANCE_OFFICER: new Set([
    'overview:read',
    'fleets:read',
    'fleets:certify',
    'missions:read',
    'controls:read',
    'controls:write',
    'gates:read',
    'firmware:read',
    'telemetry:read',
    'incidents:read',
    'incidents:write',
    'incidents:close',
    'vendors:read',
    'vendors:write',
    'vendors:approve',
    'waivers:read',
    'waivers:write',
    'waivers:approve',
    'vault:read',
    'vault:write',
    'vault:decrypt',
    'vault:hold',
    'portal:admin',
    'exports:read',
    'audit:read',
  ]),
  AUDITOR: new Set([
    'overview:read',
    'fleets:read',
    'missions:read',
    'controls:read',
    'gates:read',
    'firmware:read',
    'telemetry:read',
    'incidents:read',
    'vendors:read',
    'waivers:read',
    'vault:read',
    'exports:read',
    'audit:read',
  ]),
};

export function hasPermission(role, permission) {
  const perms = ROLE_PERMISSIONS[String(role || '').toUpperCase()];
  if (!perms) return false;
  return perms.has('*') || perms.has(permission);
}

export function assertNoPrototypePollution(obj, seen = new Set()) {
  if (!obj || typeof obj !== 'object') return;
  if (seen.has(obj)) return;
  seen.add(obj);
  if (Array.isArray(obj)) {
    for (const item of obj) assertNoPrototypePollution(item, seen);
    return;
  }
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_KEYS.has(key)) {
      const err = new Error(`Forbidden property key detected: ${key}`);
      err.statusCode = 400;
      err.code = 'PROTOTYPE_POLLUTION_BLOCKED';
      throw err;
    }
    assertNoPrototypePollution(obj[key], seen);
  }
}

export function safeEqual(a, b) {
  const bufA = Buffer.from(String(a ?? ''), 'utf8');
  const bufB = Buffer.from(String(b ?? ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function sha256Hex(data) {
  return crypto.createHash('sha256').update(typeof data === 'string' ? data : JSON.stringify(data)).digest('hex');
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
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

/* ==================== RFC 6238 TOTP (Dual-Control 2FA) ==================== */
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Decode(secret) {
  const clean = String(secret || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = '';
  for (const ch of clean) {
    const val = BASE32_ALPHABET.indexOf(ch);
    if (val < 0) continue;
    bits += val.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  return Buffer.from(bytes);
}

export function generateTotpSecret(bytesLen = 20) {
  const buf = crypto.randomBytes(bytesLen);
  let bits = '';
  for (const b of buf) bits += b.toString(2).padStart(8, '0');
  let out = '';
  for (let i = 0; i < bits.length; i += 5) {
    const chunk = bits.slice(i, i + 5).padEnd(5, '0');
    out += BASE32_ALPHABET[parseInt(chunk, 2)];
  }
  return out;
}

export function generateTotpCode(secret, nowMs = Date.now(), stepSeconds = 30, digits = 6) {
  const key = base32Decode(secret);
  const counter = Math.floor(nowMs / 1000 / stepSeconds);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  counterBuf.writeUInt32BE(counter >>> 0, 4);
  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binCode =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(binCode % (10 ** digits)).padStart(digits, '0');
}

export function verifyTotpCode(secret, code, { nowMs = Date.now(), stepSeconds = 30, windowSteps = 1 } = {}) {
  const cleanCode = String(code || '').trim();
  if (!/^\d{6}$/.test(cleanCode)) return false;
  for (let delta = -windowSteps; delta <= windowSteps; delta += 1) {
    const expected = generateTotpCode(secret, nowMs + delta * stepSeconds * 1000, stepSeconds);
    if (safeEqual(expected, cleanCode)) return true;
  }
  return false;
}

/* ==================== Ed25519 Signing & JWKS ==================== */
export function generateEd25519KeyRecord(kidPrefix = 'dsf-ed25519') {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicJwk = publicKey.export({ format: 'jwk' });
  const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const publicPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const kid = `${kidPrefix}-${crypto.randomBytes(4).toString('hex')}`;
  return {
    kid,
    alg: 'EdDSA',
    kty: 'OKP',
    crv: 'Ed25519',
    use: 'sig',
    x: publicJwk.x,
    publicPem,
    privatePem,
    status: 'ACTIVE',
    createdAt: new Date().toISOString(),
  };
}

export function exportPublicJwks(keyRecords) {
  return {
    keys: (keyRecords || []).map((k) => ({
      kid: k.kid,
      kty: 'OKP',
      crv: 'Ed25519',
      alg: 'EdDSA',
      use: 'sig',
      x: k.x,
      status: k.status,
      createdAt: k.createdAt,
    })),
  };
}

export const CERT_PREFIXES = {
  FLEET_SCOPE: 'UASC1',
  PREFLIGHT_GATE: 'UASG1',
  FLIGHT_PLAN: 'UAFP1',
  FIRMWARE_OTA: 'UAFW1',
  TELEMETRY_AUDIT: 'UATL1',
  INCIDENT_DOSSIER: 'UAIN1',
  NDAA_VENDOR: 'UAVN1',
  WAIVER: 'UAWV1',
  AUDIT_PACK: 'UAPA1',
  PORTAL_TOKEN: 'UAPT1',
};

export function issueEd25519Certificate(prefix, payload, activeKey) {
  const header = {
    alg: 'EdDSA',
    typ: 'DSF-CERT',
    pfx: prefix,
    kid: activeKey.kid,
  };
  const body = {
    ...payload,
    iss: 'DroneSecForge/1.0.0',
    iat: Math.floor(Date.now() / 1000),
    jti: `${prefix.toLowerCase()}-${crypto.randomBytes(8).toString('hex')}`,
  };
  const headerB64 = base64UrlEncode(canonicalJson(header));
  const payloadB64 = base64UrlEncode(canonicalJson(body));
  const signingInput = `${prefix}.${headerB64}.${payloadB64}`;
  const sig = crypto.sign(null, Buffer.from(signingInput, 'utf8'), activeKey.privatePem);
  const sigB64 = base64UrlEncode(sig);
  return {
    prefix,
    kid: activeKey.kid,
    jti: body.jti,
    issuedAt: new Date(body.iat * 1000).toISOString(),
    certificate: `${signingInput}.${sigB64}`,
    payload: body,
  };
}

export function verifyEd25519Certificate(token, keyRecordsOrJwks) {
  const parts = String(token || '').trim().split('.');
  if (parts.length !== 4) {
    return { valid: false, error: 'Malformed certificate format (expected PREFIX.HEADER.PAYLOAD.SIG)' };
  }
  const [prefix, headerB64, payloadB64, sigB64] = parts;
  let header;
  let payload;
  try {
    header = JSON.parse(base64UrlDecode(headerB64).toString('utf8'));
    payload = JSON.parse(base64UrlDecode(payloadB64).toString('utf8'));
  } catch {
    return { valid: false, error: 'Invalid base64url JSON encoding in certificate' };
  }
  if (header.pfx !== prefix || header.alg !== 'EdDSA') {
    return { valid: false, error: 'Header prefix or algorithm mismatch' };
  }
  const keys = Array.isArray(keyRecordsOrJwks) ? keyRecordsOrJwks : (keyRecordsOrJwks?.keys || []);
  const keyRec = keys.find((k) => k.kid === header.kid);
  if (!keyRec) {
    return { valid: false, error: `Unknown signing key id: ${header.kid}` };
  }
  let publicKeyObj;
  if (keyRec.publicPem) {
    publicKeyObj = crypto.createPublicKey(keyRec.publicPem);
  } else if (keyRec.x) {
    publicKeyObj = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: keyRec.x },
      format: 'jwk',
    });
  } else {
    return { valid: false, error: 'Key record missing public key material' };
  }
  const signingInput = `${prefix}.${headerB64}.${payloadB64}`;
  const sigBuf = base64UrlDecode(sigB64);
  const ok = crypto.verify(null, Buffer.from(signingInput, 'utf8'), publicKeyObj, sigBuf);
  if (!ok) return { valid: false, error: 'Ed25519 signature verification failed' };
  if (payload.exp && Math.floor(Date.now() / 1000) > Number(payload.exp)) {
    return { valid: false, error: 'Certificate/token has expired', header, payload };
  }
  return { valid: true, prefix, header, payload };
}

/* ==================== PIN Hashing (Portal Auth) ==================== */
export function hashPin(pin, salt = crypto.randomBytes(16).toString('hex')) {
  const derived = crypto.scryptSync(String(pin), salt, 32).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPin(pin, storedHash) {
  const [salt, expected] = String(storedHash || '').split(':');
  if (!salt || !expected) return false;
  const derived = crypto.scryptSync(String(pin), salt, 32).toString('hex');
  return safeEqual(derived, expected);
}

/* ==================== SSRF Hardening (IPv4 + IPv6) ==================== */
export function isPrivateOrReservedIp(rawIp) {
  if (!rawIp) return true;
  let ip = String(rawIp).trim().toLowerCase();
  if (ip.startsWith('[') && ip.endsWith(']')) ip = ip.slice(1, -1);
  if (ip.startsWith('::ffff:')) {
    const mapped = ip.slice(7);
    if (net.isIPv4(mapped)) return isPrivateOrReservedIp(mapped);
  }
  if (net.isIPv4(ip)) {
    const octets = ip.split('.').map(Number);
    const [a, b] = octets;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    if (ip === '::' || ip === '::1' || ip === '::0') return true;
    // Detect expanded IPv6 unspecified (0:0:...:0) and loopback (0:0:...:1)
    const groups = ip.split(':');
    if (groups.length === 8 && groups.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) {
      const nums = groups.map((g) => parseInt(g, 16));
      const allFirstSevenZero = nums.slice(0, 7).every((n) => n === 0);
      if (allFirstSevenZero && (nums[7] === 0 || nums[7] === 1)) return true;
    }
    // Check hex-encoded IPv4-mapped IPv6 like ::ffff:7f00:0001 BEFORE prefix block
    const hexMapped = /^(?:0{1,4}:){5}ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$|^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(ip);
    if (hexMapped) {
      const hiHex = hexMapped[1] || hexMapped[3];
      const loHex = hexMapped[2] || hexMapped[4];
      const hi = parseInt(hiHex, 16);
      const lo = parseInt(loHex, 16);
      const v4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
      return isPrivateOrReservedIp(v4);
    }
    if (ip.startsWith('fc') || ip.startsWith('fd')) return true;
    if (/^fe[89ab]/i.test(ip)) return true;
    if (ip.startsWith('ff')) return true;
    if (ip.startsWith('2001:db8:')) return true;
    if (ip.startsWith('::ffff:')) return true;
    return false;
  }
  return true;
}

export async function assertSafeWebhookUrl(rawUrl, { resolveDns = false } = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || ''));
  } catch {
    const err = new Error('Invalid webhook URL format');
    err.statusCode = 400;
    err.code = 'INVALID_WEBHOOK_URL';
    throw err;
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    const err = new Error('Webhook URL must use http or https protocol');
    err.statusCode = 400;
    err.code = 'SSRF_PROTOCOL_BLOCKED';
    throw err;
  }
  if (parsed.username || parsed.password) {
    const err = new Error('Webhook URL must not embed credentials');
    err.statusCode = 400;
    err.code = 'SSRF_CREDENTIALS_BLOCKED';
    throw err;
  }
  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname === 'metadata.google.internal' ||
    hostname === '169.254.169.254'
  ) {
    const err = new Error(`SSRF blocked: forbidden webhook host (${hostname})`);
    err.statusCode = 400;
    err.code = 'SSRF_HOST_BLOCKED';
    throw err;
  }
  if (net.isIP(hostname) && isPrivateOrReservedIp(hostname)) {
    const err = new Error(`SSRF blocked: private/loopback IP address (${hostname})`);
    err.statusCode = 400;
    err.code = 'SSRF_PRIVATE_IP_BLOCKED';
    throw err;
  }
  // Reject decimal/octal/hex IP obfuscations like http://2130706433 or http://0x7f000001
  if (/^(0x[0-9a-f]+|\d+|0[0-7]+(\.0?[0-7]+)*)$/i.test(hostname)) {
    const err = new Error(`SSRF blocked: obfuscated numeric IP host (${hostname})`);
    err.statusCode = 400;
    err.code = 'SSRF_OBFUSCATED_IP_BLOCKED';
    throw err;
  }
  if (resolveDns && !net.isIP(hostname)) {
    try {
      const records = await dns.lookup(hostname, { all: true });
      for (const rec of records) {
        if (isPrivateOrReservedIp(rec.address)) {
          const err = new Error(`SSRF blocked: DNS resolved to private IP (${rec.address})`);
          err.statusCode = 400;
          err.code = 'SSRF_DNS_PRIVATE_IP_BLOCKED';
          throw err;
        }
      }
    } catch (err) {
      if (err.code && err.code.startsWith('SSRF_')) throw err;
    }
  }
  return parsed.toString();
}

export function sanitizeHostHeader(hostHeader, fallback = 'localhost:4186') {
  const clean = String(hostHeader || '').trim();
  if (/^[a-zA-Z0-9.-]+(:\d{1,5})?$/.test(clean) && !clean.includes('..')) {
    return clean;
  }
  return fallback;
}

export function neutralizeCsvCell(value) {
  const raw = value === null || value === undefined ? '' : String(value);
  const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function computeStyleCspHash(cssText) {
  const digest = crypto.createHash('sha256').update(cssText, 'utf8').digest('base64');
  return `'sha256-${digest}'`;
}

export function buildSecurityHeaders({ styleHash = null, allowFraming = false } = {}) {
  const styleSrc = styleHash ? `'self' ${styleHash}` : "'self'";
  return {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': allowFraming ? 'SAMEORIGIN' : 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'geolocation=(), microphone=(), camera=(), payment=()',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Content-Security-Policy': [
      "default-src 'self'",
      "script-src 'self'",
      `style-src ${styleSrc}`,
      "img-src 'self' data:",
      "connect-src 'self'",
      "font-src 'self'",
      "object-src 'none'",
      "base-uri 'self'",
      allowFraming ? "frame-ancestors 'self'" : "frame-ancestors 'none'",
      "form-action 'self'",
    ].join('; '),
  };
}

/* ==================== Rate Limiter ==================== */
export class SlidingWindowRateLimiter {
  constructor({ windowMs = 60_000, maxRequests = 300, maxBuckets = 10_000 } = {}) {
    this.windowMs = windowMs;
    this.maxRequests = maxRequests;
    this.maxBuckets = maxBuckets;
    this.buckets = new Map();
  }

  prune(now = Date.now()) {
    const cutoff = now - this.windowMs;
    for (const [k, timestamps] of this.buckets.entries()) {
      const active = timestamps.filter((ts) => ts > cutoff);
      if (active.length === 0) {
        this.buckets.delete(k);
      } else {
        this.buckets.set(k, active);
      }
    }
  }

  check(key) {
    const now = Date.now();
    if (this.buckets.size >= this.maxBuckets) {
      this.prune(now);
    }
    const cutoff = now - this.windowMs;
    const list = (this.buckets.get(key) || []).filter((ts) => ts > cutoff);
    if (list.length >= this.maxRequests) {
      this.buckets.set(key, list);
      return { allowed: false, remaining: 0, resetMs: list[0] + this.windowMs - now };
    }
    list.push(now);
    this.buckets.set(key, list);
    return { allowed: true, remaining: this.maxRequests - list.length, resetMs: this.windowMs };
  }
}
