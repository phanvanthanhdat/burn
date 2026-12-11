import crypto from 'node:crypto';
import net from 'node:net';

export const ROLE_PREFIX = {
  admin: 'sf_adm_',
  indexer: 'sf_idx_',
  public: 'sf_pub_',
  observer: 'sf_obs_'
};

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input)).digest('hex');
}

export function randomId(prefix = 'id', bytes = 8) {
  return `${prefix}_${crypto.randomBytes(bytes).toString('hex')}`;
}

export function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

// --- AES-256-GCM Secret Envelope with AAD ---
function deriveKey(masterSecret) {
  return crypto.createHash('sha256').update(String(masterSecret || 'searchforge-dev-master-secret')).digest();
}

export function encryptSecret(plaintext, masterSecret, aad = 'searchforge:secret') {
  const key = deriveKey(masterSecret);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const enc = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `enc:v1:${iv.toString('base64')}:${tag.toString('base64')}:${enc.toString('base64')}`;
}

export function decryptSecret(envelope, masterSecret, aad = 'searchforge:secret') {
  if (!envelope || !String(envelope).startsWith('enc:v1:')) return String(envelope || '');
  const parts = String(envelope).split(':');
  if (parts.length !== 5) throw new Error('Invalid encrypted secret envelope');
  const key = deriveKey(masterSecret);
  const iv = Buffer.from(parts[2], 'base64');
  const tag = Buffer.from(parts[3], 'base64');
  const data = Buffer.from(parts[4], 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(Buffer.from(aad, 'utf8'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
}

// --- SSRF Guard ---
function isPrivateIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true; // Cloud metadata IMDS
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  return false;
}

function isPrivateIpv6(ip) {
  const low = ip.toLowerCase();
  if (low === '::1' || low === '::' || low.startsWith('fc') || low.startsWith('fd') || low.startsWith('fe80')) return true;
  if (low.startsWith('::ffff:')) {
    return isPrivateIpv4(low.slice(7));
  }
  return false;
}

export function validateWebhookUrl(rawUrl, allowPrivate = false) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl));
  } catch {
    return { valid: false, reason: 'INVALID_URL' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { valid: false, reason: 'PROTOCOL_NOT_ALLOWED' };
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!allowPrivate) {
    if (
      host === 'localhost' ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host === 'metadata.google.internal' ||
      host === '169.254.169.254'
    ) {
      return { valid: false, reason: 'SSRF_BLOCKED_HOST' };
    }
    const ipType = net.isIP(host);
    if (ipType === 4 && isPrivateIpv4(host)) {
      return { valid: false, reason: 'SSRF_BLOCKED_PRIVATE_IPV4' };
    }
    if (ipType === 6 && isPrivateIpv6(host)) {
      return { valid: false, reason: 'SSRF_BLOCKED_PRIVATE_IPV6' };
    }
  }
  return { valid: true, url: parsed.toString() };
}

// --- HMAC-SHA256 Webhook Signing (Dual-Secret Rotation) ---
export function signWebhookPayload(payloadStr, secret, timestampSec = Math.floor(Date.now() / 1000)) {
  const mac = crypto
    .createHmac('sha256', String(secret))
    .update(`${timestampSec}.${payloadStr}`)
    .digest('hex');
  return {
    timestamp: String(timestampSec),
    signature: `t=${timestampSec},v1=${mac}`
  };
}

export function verifyWebhookSignature(payloadStr, signatureHeader, secrets, toleranceSec = 300) {
  if (!signatureHeader) return { valid: false, reason: 'MISSING_SIGNATURE' };
  const parts = Object.fromEntries(
    String(signatureHeader)
      .split(',')
      .map((s) => s.trim().split('='))
      .filter((p) => p.length === 2)
  );
  const ts = Number(parts.t);
  const sig = parts.v1;
  if (!Number.isFinite(ts) || !sig) return { valid: false, reason: 'MALFORMED_SIGNATURE' };
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > toleranceSec) return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };

  const secretList = Array.isArray(secrets) ? secrets.filter(Boolean) : [secrets].filter(Boolean);
  for (const sec of secretList) {
    const expected = crypto
      .createHmac('sha256', String(sec))
      .update(`${ts}.${payloadStr}`)
      .digest('hex');
    if (timingSafeEqualStr(expected, sig)) {
      return { valid: true, timestamp: ts };
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

// --- Zero-Leakage HMAC-Signed Secured Multi-Tenant Search Portal Token ---
export function issueSecuredSearchToken(payload, portalSecret, ttlSeconds = 3600) {
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    jti: randomId('jti', 8),
    iat: now,
    exp: now + Math.max(60, Math.min(86400 * 30, Number(ttlSeconds) || 3600)),
    tenantId: payload.tenantId || null,
    allowedIndices: Array.isArray(payload.allowedIndices) ? payload.allowedIndices : [],
    restrictFilter: payload.restrictFilter ? String(payload.restrictFilter) : '',
    label: payload.label || 'Tenant Search Portal'
  };
  const encoded = Buffer.from(JSON.stringify(claims), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', String(portalSecret)).update(encoded).digest('base64url');
  return {
    token: `sfp1.${encoded}.${sig}`,
    claims
  };
}

export function verifySecuredSearchToken(token, portalSecret, revokedJtis = []) {
  if (!token || typeof token !== 'string') return { valid: false, reason: 'MISSING_TOKEN' };
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'sfp1') return { valid: false, reason: 'MALFORMED_TOKEN' };
  const [, encoded, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', String(portalSecret)).update(encoded).digest('base64url');
  if (!timingSafeEqualStr(sig, expectedSig)) return { valid: false, reason: 'INVALID_SIGNATURE' };

  let claims;
  try {
    claims = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, reason: 'CORRUPT_CLAIMS' };
  }
  const now = Math.floor(Date.now() / 1000);
  if (!claims.exp || now > claims.exp) return { valid: false, reason: 'TOKEN_EXPIRED' };
  if (revokedJtis.includes(claims.jti)) return { valid: false, reason: 'TOKEN_REVOKED' };
  return { valid: true, claims };
}

// --- Scoped API Keys ---
export function generateApiKey(role = 'public') {
  const prefix = ROLE_PREFIX[role] || ROLE_PREFIX.public;
  const raw = `${prefix}${crypto.randomBytes(18).toString('hex')}`;
  return {
    rawKey: raw,
    keyHash: sha256Hex(raw),
    keyPrefix: raw.slice(0, 14) + '...'
  };
}

// --- Per-Key Token Bucket Rate Limiter ---
export class RateLimiter {
  constructor() {
    this.buckets = new Map();
  }

  consume(keyId, limitPerMinute = 120) {
    const capacity = Math.max(1, Number(limitPerMinute) || 120);
    const now = Date.now();
    const refillRatePerMs = capacity / 60000;
    let bucket = this.buckets.get(keyId);
    if (!bucket) {
      bucket = { tokens: capacity, lastRefill: now };
      this.buckets.set(keyId, bucket);
    } else {
      const elapsed = Math.max(0, now - bucket.lastRefill);
      bucket.tokens = Math.min(capacity, bucket.tokens + elapsed * refillRatePerMs);
      bucket.lastRefill = now;
    }
    if (bucket.tokens >= 1) {
      bucket.tokens -= 1;
      return {
        allowed: true,
        limit: capacity,
        remaining: Math.floor(bucket.tokens),
        retryAfterSec: 0
      };
    }
    const deficit = 1 - bucket.tokens;
    const retryAfterSec = Math.max(1, Math.ceil(deficit / refillRatePerMs / 1000));
    return {
      allowed: false,
      limit: capacity,
      remaining: 0,
      retryAfterSec
    };
  }
}

// --- Tamper-Evident SHA-256 Audit Chain ---
export function computeAuditHash(entry, prevHash) {
  const canonical = JSON.stringify({
    seq: entry.seq,
    ts: entry.ts,
    actor: entry.actor,
    action: entry.action,
    resource: entry.resource,
    details: entry.details,
    prevHash: prevHash || 'GENESIS'
  });
  return sha256Hex(canonical);
}

export function appendAuditEntry(auditLog, { actor, action, resource, details = {} }) {
  const prev = auditLog.length > 0 ? auditLog[auditLog.length - 1] : null;
  const prevHash = prev ? prev.hash : 'GENESIS';
  const entry = {
    seq: auditLog.length + 1,
    id: randomId('aud', 6),
    ts: new Date().toISOString(),
    actor: actor || 'system',
    action,
    resource: resource || 'system',
    details,
    prevHash
  };
  entry.hash = computeAuditHash(entry, prevHash);
  auditLog.push(entry);
  return entry;
}

export function verifyAuditChain(auditLog) {
  let prevHash = 'GENESIS';
  for (let i = 0; i < auditLog.length; i++) {
    const entry = auditLog[i];
    if (entry.prevHash !== prevHash) {
      return { valid: false, brokenAtSeq: entry.seq, reason: 'PREV_HASH_MISMATCH', total: auditLog.length };
    }
    const expected = computeAuditHash(entry, prevHash);
    if (entry.hash !== expected) {
      return { valid: false, brokenAtSeq: entry.seq, reason: 'ENTRY_HASH_TAMPERED', total: auditLog.length };
    }
    prevHash = entry.hash;
  }
  return { valid: true, total: auditLog.length, headHash: prevHash };
}
