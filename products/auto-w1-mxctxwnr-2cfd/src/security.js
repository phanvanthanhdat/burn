import crypto from 'node:crypto';
import net from 'node:net';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function safeEqual(a, b) {
  const bufA = Buffer.from(String(a ?? ''), 'utf8');
  const bufB = Buffer.from(String(b ?? ''), 'utf8');
  if (bufA.length !== bufB.length) {
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

export function generateId(prefix = 'id') {
  return `${prefix}_${crypto.randomBytes(8).toString('hex')}`;
}

export function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function stripDangerousKeys(obj) {
  if (obj === null || typeof obj !== 'object') return obj;
  if (Array.isArray(obj)) return obj.map(stripDangerousKeys);
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    out[k] = stripDangerousKeys(v);
  }
  return out;
}

export function generateSecretBase32(bytes = 20) {
  const buf = crypto.randomBytes(bytes);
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
  const clean = String(str || '').toUpperCase().replace(/=+$/g, '').replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

export function generateTotp(secretBase32, nowMs = Date.now(), stepSec = 30, digits = 6) {
  const key = base32Decode(secretBase32);
  const counter = Math.floor(nowMs / 1000 / stepSec);
  const msg = Buffer.alloc(8);
  msg.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  msg.writeUInt32BE(counter >>> 0, 4);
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

export function verifyTotp(secretBase32, token, nowMs = Date.now(), windowSteps = 1) {
  const normalized = String(token || '').trim();
  if (!/^\d{6}$/.test(normalized)) return false;
  for (let delta = -windowSteps; delta <= windowSteps; delta += 1) {
    const candidate = generateTotp(secretBase32, nowMs + delta * 30000);
    if (safeEqual(candidate, normalized)) return true;
  }
  return false;
}

export function hashPin(pin) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(pin), salt, 32).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPin(pin, storedHash) {
  if (!storedHash || !String(storedHash).includes(':')) return false;
  const [salt, expected] = String(storedHash).split(':');
  const derived = crypto.scryptSync(String(pin || ''), salt, 32).toString('hex');
  return safeEqual(derived, expected);
}

export function createEd25519KeyPair(kid = `subsea-ed25519-${crypto.randomBytes(4).toString('hex')}`) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicJwk = publicKey.export({ format: 'jwk' });
  return {
    kid,
    created_at: new Date().toISOString(),
    status: 'ACTIVE',
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    jwk: {
      kty: publicJwk.kty,
      crv: publicJwk.crv,
      x: publicJwk.x,
      kid,
      use: 'sig',
      alg: 'EdDSA'
    }
  };
}

export function signCertificate(prefix, payload, keyPair) {
  const header = {
    alg: 'EdDSA',
    typ: prefix,
    kid: keyPair.kid,
    iss: 'SubseaSecForge/1.0.0'
  };
  const body = {
    ...payload,
    jti: payload.jti || generateId(prefix.toLowerCase()),
    iat: payload.iat || Math.floor(Date.now() / 1000)
  };
  const headerB64 = Buffer.from(canonicalJson(header), 'utf8').toString('base64url');
  const payloadB64 = Buffer.from(canonicalJson(body), 'utf8').toString('base64url');
  const signingInput = `${prefix}.${headerB64}.${payloadB64}`;
  const sig = crypto.sign(null, Buffer.from(signingInput, 'utf8'), keyPair.privateKeyPem);
  const sigB64 = sig.toString('base64url');
  return {
    certificate: `${signingInput}.${sigB64}`,
    prefix,
    kid: keyPair.kid,
    jti: body.jti,
    issued_at: new Date(body.iat * 1000).toISOString(),
    payload: body
  };
}

export function verifyCertificate(token, keyRing, expectedPrefix = null) {
  try {
    const parts = String(token || '').split('.');
    if (parts.length !== 4) {
      return { valid: false, reason: 'MALFORMED_TOKEN_SEGMENTS' };
    }
    const [prefix, headerB64, payloadB64, sigB64] = parts;
    if (expectedPrefix && prefix !== expectedPrefix) {
      return { valid: false, reason: `PREFIX_MISMATCH_EXPECTED_${expectedPrefix}` };
    }
    const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    if (header.alg !== 'EdDSA' || header.typ !== prefix) {
      return { valid: false, reason: 'INVALID_HEADER' };
    }
    const keys = Array.isArray(keyRing) ? keyRing : keyRing?.keys || [];
    const matched = keys.find((k) => k.kid === header.kid);
    if (!matched) {
      return { valid: false, reason: 'UNKNOWN_KID' };
    }
    let pubKeyObj;
    if (matched.publicKeyPem) {
      pubKeyObj = crypto.createPublicKey(matched.publicKeyPem);
    } else if (matched.jwk) {
      pubKeyObj = crypto.createPublicKey({ key: matched.jwk, format: 'jwk' });
    } else if (matched.kty === 'OKP' && matched.x) {
      pubKeyObj = crypto.createPublicKey({ key: matched, format: 'jwk' });
    } else {
      return { valid: false, reason: 'INVALID_PUBLIC_KEY' };
    }
    const signingInput = `${prefix}.${headerB64}.${payloadB64}`;
    const sigBuf = Buffer.from(sigB64, 'base64url');
    const ok = crypto.verify(null, Buffer.from(signingInput, 'utf8'), pubKeyObj, sigBuf);
    if (!ok) {
      return { valid: false, reason: 'INVALID_SIGNATURE' };
    }
    if (typeof payload.exp === 'number' && Math.floor(Date.now() / 1000) > payload.exp) {
      return { valid: false, reason: 'TOKEN_EXPIRED', header, payload };
    }
    return { valid: true, prefix, header, payload };
  } catch (err) {
    return { valid: false, reason: `VERIFY_ERROR:${err.message}` };
  }
}

function isPrivateIpv4(ip) {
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

function isBlockedIpv6(rawHost) {
  const host = rawHost.toLowerCase().replace(/^\[|\]$/g, '');
  if (host === '::' || host === '::1' || host === '0:0:0:0:0:0:0:1' || host === '0:0:0:0:0:0:0:0') return true;
  if (host.startsWith('fc') || host.startsWith('fd')) return true;
  if (host.startsWith('fe8') || host.startsWith('fe9') || host.startsWith('fea') || host.startsWith('feb')) return true;
  if (host.startsWith('::ffff:')) {
    const mapped = host.slice(7);
    if (net.isIPv4(mapped)) return isPrivateIpv4(mapped);
    // Hex-encoded IPv4-mapped IPv6 like ::ffff:7f00:1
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
  return false;
}

export function assertSafeWebhookUrl(rawUrl, options = {}) {
  const { allowLocalhostForTest = false } = options;
  let parsed;
  try {
    parsed = new URL(String(rawUrl || ''));
  } catch {
    return { safe: false, reason: 'INVALID_URL_FORMAT' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { safe: false, reason: 'DISALLOWED_SCHEME' };
  }
  if (parsed.username || parsed.password) {
    return { safe: false, reason: 'CREDENTIALS_IN_URL_FORBIDDEN' };
  }
  const hostname = parsed.hostname.toLowerCase();
  const unwrapped = hostname.replace(/^\[|\]$/g, '');
  if (!allowLocalhostForTest) {
    if (
      unwrapped === 'localhost' ||
      unwrapped.endsWith('.localhost') ||
      unwrapped.endsWith('.local') ||
      unwrapped.endsWith('.internal') ||
      unwrapped === 'metadata.google.internal'
    ) {
      return { safe: false, reason: 'SSRF_LOCAL_OR_INTERNAL_HOST_BLOCKED' };
    }
    // Reject purely numeric or hex/octal obfuscated IP hosts
    if (/^(0x[0-9a-f]+|\d+)$/i.test(unwrapped)) {
      return { safe: false, reason: 'SSRF_OBFUSCATED_IP_BLOCKED' };
    }
    const ipType = net.isIP(unwrapped);
    if (ipType === 4 && isPrivateIpv4(unwrapped)) {
      return { safe: false, reason: 'SSRF_PRIVATE_IPV4_BLOCKED' };
    }
    if (ipType === 6 && isBlockedIpv6(unwrapped)) {
      return { safe: false, reason: 'SSRF_PRIVATE_OR_LOOPBACK_IPV6_BLOCKED' };
    }
  }
  return { safe: true, url: parsed.toString(), hostname: unwrapped };
}

export function sanitizeHostHeader(hostHeader, fallback = 'localhost:4128') {
  const raw = String(hostHeader || '').trim();
  if (!raw) return fallback;
  // Strictly allow hostname[:port] or [ipv6][:port] without CR/LF/spaces/slashes/at-signs
  if (/^[a-zA-Z0-9.-]{1,253}(:\d{1,5})?$/.test(raw) && !raw.includes('..')) {
    return raw;
  }
  if (/^\[[0-9a-fA-F:]+\](:\d{1,5})?$/.test(raw)) {
    return raw;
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

export function neutralizeCsvCell(value) {
  let str = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function applySecurityHeaders(res, options = {}) {
  const { csp } = options;
  const defaultCsp =
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
  res.setHeader('Content-Security-Policy', csp || defaultCsp);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('Cache-Control', 'no-store');
}

export function createRateLimiter({ windowMs = 60_000, maxRequests = 300 } = {}) {
  const buckets = new Map();
  return function checkLimit(key) {
    const now = Date.now();
    let bucket = buckets.get(key);
    if (!bucket || now - bucket.start >= windowMs) {
      bucket = { start: now, count: 0 };
      buckets.set(key, bucket);
    }
    bucket.count += 1;
    if (buckets.size > 5000) {
      for (const [k, b] of buckets.entries()) {
        if (now - b.start >= windowMs) buckets.delete(k);
      }
    }
    return {
      allowed: bucket.count <= maxRequests,
      remaining: Math.max(0, maxRequests - bucket.count),
      resetAt: bucket.start + windowMs
    };
  };
}
