import crypto from 'node:crypto';
import net from 'node:net';

/**
 * RigSecForge Cryptographic, Auth, Ed25519 Certificate + JWKS,
 * Tamper-Evident SHA-256 Hash Chain, RFC 6238 TOTP/2FA & SSRF-Guard Engine.
 * Zero external dependencies — Node.js 18+ native crypto only.
 */

export const CERT_PREFIXES = Object.freeze([
  'RGSC1', // Offshore Rig / FPSO Scope & Regulatory Classification Certificate
  'RGSG1', // BOP Well-Control, Safety-PLC & Subsea ESD Interlock Gate Certificate
  'RGFW1', // Signed BOP / ESD / Drilling PLC Firmware OTA Certificate
  'RGCR1', // BOP Accumulator, Well-Kick, H2S/LEL & FPSO IGS Telemetry Certificate
  'RGIN1', // Offshore Cyber-Physical & Well-Control Incident Filing Certificate
  'RGVN1', // Drilling Contractor, BOP OEM & Subsea Integrator Attestation Certificate
  'RGWV1', // Dual-Control 2FA Risk Waiver Certificate
  'RGPA1', // Executive Regulatory Audit Pack Certificate
  'RGPT1', // Zero-Leakage Regulator (BSEE / USCG / Havtil / UK HSE) Portal Token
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

export function generateEd25519KeyRecord(kidPrefix = 'rgsf') {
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
    if (!CERT_PREFIXES.includes(prefix)) {
      return { valid: false, error: `Unsupported certificate prefix: ${prefix}` };
    }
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
      return { valid: false, error: `Unknown signing key kid=${payload.kid}` };
    }

    const keyObj = match.publicPem
      ? crypto.createPublicKey(match.publicPem)
      : crypto.createPublicKey({ key: match.publicJwk || match, format: 'jwk' });

    const signingInput = `${prefix}.${bodyB64}`;
    const sigBuf = base64UrlDecode(sigB64);
    const ok = crypto.verify(null, Buffer.from(signingInput, 'utf8'), keyObj, sigBuf);
    if (!ok) return { valid: false, error: 'Ed25519 signature verification failed' };

    if (payload.expiresAt && Date.parse(payload.expiresAt) < Date.now()) {
      return { valid: false, expired: true, error: 'Certificate has expired', payload };
    }
    if (options.revokedJtis && options.revokedJtis.includes(payload.jti)) {
      return { valid: false, revoked: true, error: 'Certificate JTI has been revoked', payload };
    }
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

export function hashPin(pin, salt = crypto.randomBytes(16).toString('hex')) {
  const derived = crypto.pbkdf2Sync(String(pin), salt, 10000, 32, 'sha256').toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPin(pin, storedHash) {
  if (typeof storedHash !== 'string' || !storedHash.includes(':')) return false;
  const [salt, expected] = storedHash.split(':');
  const actual = crypto.pbkdf2Sync(String(pin), salt, 10000, 32, 'sha256').toString('hex');
  return timingSafeEqualStr(actual, expected);
}

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function decodeBase32(secret) {
  const clean = String(secret).toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = '';
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) continue;
    bits += idx.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  return Buffer.from(bytes);
}

export function computeTotp(secretBase32, timestampMs = Date.now(), stepSec = 30) {
  const key = decodeBase32(secretBase32);
  const counter = Math.floor(timestampMs / 1000 / stepSec);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter), 0);
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(code % 1000000).padStart(6, '0');
}

export function verifyTotp(secretBase32, token, timestampMs = Date.now(), windowSteps = 1) {
  const clean = String(token || '').trim();
  if (!/^\d{6}$/.test(clean)) return false;
  for (let delta = -windowSteps; delta <= windowSteps; delta++) {
    const candidate = computeTotp(secretBase32, timestampMs + delta * 30000);
    if (timingSafeEqualStr(clean, candidate)) return true;
  }
  return false;
}

export function appendAuditChain(auditChain, eventInput) {
  const prevHash = auditChain.length > 0 ? auditChain[auditChain.length - 1].hash : '0'.repeat(64);
  const seq = auditChain.length + 1;
  const entryCore = {
    seq,
    timestamp: new Date().toISOString(),
    actor: eventInput.actor || 'system',
    action: eventInput.action,
    facilityId: eventInput.facilityId || 'global',
    details: eventInput.details || {},
    prevHash,
  };
  const hash = sha256Hex(canonicalJson(entryCore));
  const record = { ...entryCore, hash };
  auditChain.push(record);
  return record;
}

export function verifyAuditChain(auditChain) {
  if (!Array.isArray(auditChain)) {
    return { intact: false, count: 0, error: 'Audit chain is not an array' };
  }
  let expectedPrev = '0'.repeat(64);
  for (let i = 0; i < auditChain.length; i++) {
    const entry = auditChain[i];
    if (entry.seq !== i + 1) {
      return { intact: false, count: auditChain.length, brokenIndex: i, error: 'Sequence mismatch' };
    }
    if (entry.prevHash !== expectedPrev) {
      return { intact: false, count: auditChain.length, brokenIndex: i, error: 'prevHash linkage broken' };
    }
    const { hash, ...core } = entry;
    const recomputed = sha256Hex(canonicalJson(core));
    if (!timingSafeEqualStr(recomputed, hash)) {
      return { intact: false, count: auditChain.length, brokenIndex: i, error: 'Entry hash tampered' };
    }
    expectedPrev = hash;
  }
  return { intact: true, count: auditChain.length, headHash: expectedPrev };
}

function isPrivateOrLoopbackIp(ipRaw) {
  const ip = String(ipRaw).replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  if (!ip) return true;
  if (ip === 'localhost' || ip === '0.0.0.0' || ip === '::' || ip === '::1') return true;
  if (ip.startsWith('::ffff:')) {
    const v4 = ip.slice(7);
    return isPrivateOrLoopbackIp(v4);
  }
  const ipType = net.isIP(ip);
  if (ipType === 4) {
    const octets = ip.split('.').map(Number);
    const [a, b] = octets;
    if (a === 10) return true;
    if (a === 127) return true;
    if (a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (ipType === 6) {
    if (ip === '::1' || ip === '::') return true;
    if (ip.startsWith('fe80:') || ip.startsWith('fc') || ip.startsWith('fd')) return true;
    if (ip.startsWith('ff')) return true;
    return false;
  }
  return false;
}

export function validateWebhookUrl(rawUrl) {
  try {
    const parsed = new URL(String(rawUrl));
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return { valid: false, error: 'Only http/https protocols are allowed' };
    }
    if (parsed.username || parsed.password) {
      return { valid: false, error: 'Embedded URL credentials are forbidden' };
    }
    const host = parsed.hostname.toLowerCase();
    const cleanHost = host.replace(/^\[|\]$/g, '');
    if (
      cleanHost === 'localhost' ||
      cleanHost.endsWith('.local') ||
      cleanHost.endsWith('.internal') ||
      cleanHost.endsWith('.localhost') ||
      cleanHost === 'metadata.google.internal'
    ) {
      return { valid: false, error: `SSRF blocked internal hostname: ${host}` };
    }
    if (net.isIP(cleanHost) || cleanHost.includes(':')) {
      if (isPrivateOrLoopbackIp(cleanHost)) {
        return { valid: false, error: `SSRF blocked private/loopback IP: ${host}` };
      }
    }
    return { valid: true, url: parsed.toString(), hostname: cleanHost };
  } catch (err) {
    return { valid: false, error: `Invalid webhook URL: ${err.message}` };
  }
}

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

export function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function sanitizeHostHeader(hostHeader, fallback = '127.0.0.1:4134') {
  if (typeof hostHeader !== 'string') return fallback;
  const trimmed = hostHeader.trim();
  if (/^[a-zA-Z0-9.-]+(:\d{1,5})?$/.test(trimmed)) return trimmed;
  if (/^\[[0-9a-fA-F:]+\](:\d{1,5})?$/.test(trimmed)) return trimmed;
  return fallback;
}
