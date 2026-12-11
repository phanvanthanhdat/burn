import crypto from 'node:crypto';
import net from 'node:net';

/**
 * H2SecForge Cryptographic, Auth, Certificate (Ed25519 + JWKS),
 * Tamper-Evident Hash Chain, TOTP/2FA & SSRF-Guard Security Engine.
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
    // Compare against dummy to keep constant timing behavior
    crypto.timingSafeEqual(ba, Buffer.alloc(ba.length));
    return false;
  }
  return crypto.timingSafeEqual(ba, bb);
}

/**
 * Deterministic canonical JSON serializer (sorted keys recursively, handles BigInt safely).
 */
export function canonicalJson(value) {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'bigint') return JSON.stringify(value.toString());
  if (typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(',')}]`;
  }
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

export function generateEd25519KeyRecord(kidPrefix = 'h2sf') {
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
 * Supported prefixes: H2SC1, H2SG1, H2FW1, H2RF1, H2IN1, H2VN1, H2WV1, H2PA1, H2PT1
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
    const matched = keys.find((k) => (k.kid || k.publicJwk?.kid) === payload.kid);
    if (!matched) {
      return { valid: false, error: `Unknown signing key kid=${payload.kid}` };
    }
    if (options.revokedJtis && options.revokedJtis.has(payload.jti)) {
      return { valid: false, error: 'Certificate JTI has been revoked', revoked: true, payload };
    }
    if (payload.expiresAt && Date.now() > Date.parse(payload.expiresAt)) {
      return { valid: false, error: 'Certificate has expired', expired: true, payload };
    }
    const pubKey = matched.publicPem
      ? crypto.createPublicKey(matched.publicPem)
      : crypto.createPublicKey({ key: matched.publicJwk || matched, format: 'jwk' });
    const sigBuf = base64UrlDecode(sigB64);
    const ok = crypto.verify(null, Buffer.from(`${prefix}.${bodyB64}`, 'utf8'), pubKey, sigBuf);
    if (!ok) return { valid: false, error: 'Invalid Ed25519 signature' };
    return {
      valid: true,
      certType: prefix,
      kid: payload.kid,
      jti: payload.jti,
      payload,
    };
  } catch (err) {
    return { valid: false, error: `Verification error: ${err.message}` };
  }
}

/**
 * Hash a PIN or API key using scrypt with random salt.
 */
export function hashSecret(secret) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(secret), salt, 32).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

export function verifySecret(secret, stored) {
  if (typeof stored !== 'string' || !stored.startsWith('scrypt$')) return false;
  const parts = stored.split('$');
  if (parts.length !== 3) return false;
  const [, salt, hashHex] = parts;
  const derived = crypto.scryptSync(String(secret), salt, 32).toString('hex');
  return timingSafeEqualStr(derived, hashHex);
}

/**
 * Deterministic 6-digit TOTP (RFC 6238 HMAC-SHA1, 30s window) for Dual-Control 2FA e-Signatures.
 */
export function generateTotpCode(secretHex, timestampMs = Date.now(), stepSec = 30) {
  const counter = Math.floor(timestampMs / 1000 / stepSec);
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  buf.writeUInt32BE(counter >>> 0, 4);
  const key = Buffer.from(secretHex, 'hex');
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(code % 1000000).padStart(6, '0');
}

export function verifyTotpCode(secretHex, code, timestampMs = Date.now(), windowSteps = 1) {
  if (!/^\d{6}$/.test(String(code || ''))) return false;
  for (let delta = -windowSteps; delta <= windowSteps; delta += 1) {
    const candidate = generateTotpCode(secretHex, timestampMs + delta * 30000);
    if (timingSafeEqualStr(candidate, String(code))) return true;
  }
  return false;
}

/**
 * Tamper-evident append-only SHA-256 audit hash chain helper.
 */
export function appendAuditEntry(chain, entry) {
  const prevHash = chain.length > 0 ? chain[chain.length - 1].entryHash : '0'.repeat(64);
  const seq = chain.length + 1;
  const timestamp = entry.timestamp || new Date().toISOString();
  const record = {
    seq,
    id: generateId('aud'),
    timestamp,
    actor: entry.actor || 'system',
    role: entry.role || 'operator',
    action: entry.action,
    resourceType: entry.resourceType || 'system',
    resourceId: entry.resourceId || null,
    summary: entry.summary || '',
    metadata: entry.metadata || {},
    prevHash,
  };
  record.entryHash = sha256Hex(canonicalJson(record));
  chain.push(record);
  return record;
}

export function verifyAuditChain(chain) {
  if (!Array.isArray(chain)) return { valid: false, brokenAt: 0, error: 'Audit chain is not an array' };
  let expectedPrev = '0'.repeat(64);
  for (let i = 0; i < chain.length; i += 1) {
    const item = chain[i];
    if (item.seq !== i + 1) {
      return { valid: false, brokenAt: i, error: `Sequence mismatch at index ${i}` };
    }
    if (item.prevHash !== expectedPrev) {
      return { valid: false, brokenAt: i, error: `prevHash mismatch at seq ${item.seq}` };
    }
    const { entryHash, ...rest } = item;
    const recomputed = sha256Hex(canonicalJson(rest));
    if (!timingSafeEqualStr(recomputed, entryHash)) {
      return { valid: false, brokenAt: i, error: `entryHash tampered at seq ${item.seq}` };
    }
    expectedPrev = entryHash;
  }
  return { valid: true, count: chain.length, headHash: expectedPrev };
}

/**
 * SSRF Defense: Validate outbound webhook URLs against private, loopback, link-local,
 * IPv6 ULA/loopback, cloud metadata (169.254.169.254), and non-HTTP(S) schemes.
 */
export function isPrivateOrBlockedIp(ip) {
  if (!ip) return true;
  const clean = ip.replace(/^\[|\]$/g, '').toLowerCase();
  if (clean === 'localhost' || clean.endsWith('.local') || clean.endsWith('.internal')) return true;

  // IPv4-mapped IPv6
  if (clean.startsWith('::ffff:')) {
    return isPrivateOrBlockedIp(clean.slice(7));
  }

  const version = net.isIP(clean);
  if (version === 4) {
    const parts = clean.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true; // 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8
    if (a === 169 && b === 254) return true; // Link-local & AWS/GCP/Azure metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    if (a >= 224) return true; // Multicast & Reserved
    return false;
  }
  if (version === 6) {
    if (clean === '::' || clean === '::1') return true;
    if (clean.startsWith('fc') || clean.startsWith('fd')) return true; // ULA fc00::/7
    if (clean.startsWith('fe8') || clean.startsWith('fe9') || clean.startsWith('fea') || clean.startsWith('feb')) {
      return true; // Link-local fe80::/10
    }
    if (clean.startsWith('ff')) return true; // Multicast
    return false;
  }
  return false;
}

export function validateWebhookUrl(rawUrl, options = {}) {
  const allowLoopback = Boolean(options.allowLoopback);
  let parsed;
  try {
    parsed = new URL(String(rawUrl));
  } catch {
    return { valid: false, error: 'Invalid URL syntax' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { valid: false, error: `Unsupported protocol: ${parsed.protocol}` };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, error: 'Embedded credentials in webhook URL are prohibited' };
  }
  const host = parsed.hostname.toLowerCase();
  const unbracketedHost = host.replace(/^\[|\]$/g, '');
  if (!allowLoopback) {
    if (
      unbracketedHost === 'localhost' ||
      unbracketedHost === 'metadata.google.internal' ||
      unbracketedHost.endsWith('.local') ||
      unbracketedHost.endsWith('.internal')
    ) {
      return { valid: false, error: `SSRF blocked host: ${host}` };
    }
    if (net.isIP(unbracketedHost) && isPrivateOrBlockedIp(unbracketedHost)) {
      return { valid: false, error: `SSRF blocked private/reserved IP: ${host}` };
    }
  }
  return { valid: true, url: parsed.toString(), hostname: host };
}

/**
 * Sanitize Host header for OpenAPI / URL reflection (prevents Host-Header Injection / XSS).
 */
export function sanitizeHostHeader(hostHeader, fallback = 'localhost:4160') {
  if (typeof hostHeader !== 'string') return fallback;
  const trimmed = hostHeader.trim();
  if (!/^[a-zA-Z0-9.-]+(:\d{1,5})?$/.test(trimmed)) return fallback;
  return trimmed;
}

/**
 * Escape HTML special characters for XSS-safe A4 printable dossier rendering.
 */
export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Sliding-window in-memory rate limiter.
 */
export function createRateLimiter({ maxRequests = 300, windowMs = 60000 } = {}) {
  const buckets = new Map();
  return {
    check(key) {
      const now = Date.now();
      let bucket = buckets.get(key);
      if (!bucket || now - bucket.windowStart >= windowMs) {
        bucket = { windowStart: now, count: 0 };
        buckets.set(key, bucket);
      }
      bucket.count += 1;
      const remaining = Math.max(0, maxRequests - bucket.count);
      const resetAt = bucket.windowStart + windowMs;
      return {
        allowed: bucket.count <= maxRequests,
        remaining,
        limit: maxRequests,
        resetAt,
      };
    },
    reset() {
      buckets.clear();
    },
  };
}
