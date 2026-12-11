import crypto from 'node:crypto';
import net from 'node:net';

export function randomId(prefix = 'pg') {
  return `${prefix}_${crypto.randomBytes(9).toString('hex')}`;
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input ?? '')).digest('hex');
}

export function safeEqual(a, b) {
  const bufA = Buffer.from(String(a ?? ''), 'utf8');
  const bufB = Buffer.from(String(b ?? ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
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

// ============================================================================
// AES-256-GCM Vault Encryption (for Reversible PII Vault Sessions)
// ============================================================================

export function deriveMasterKey(secret) {
  const raw = String(secret || process.env.PROMPTGUARD_VAULT_KEY || 'pg-default-dev-vault-key-change-in-prod');
  return crypto.createHash('sha256').update(`promptguard:vault:v1:${raw}`).digest();
}

export function encryptVaultPayload(payload, masterKey, aadText = '') {
  const key = Buffer.isBuffer(masterKey) ? masterKey : deriveMasterKey(masterKey);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  if (aadText) {
    cipher.setAAD(Buffer.from(String(aadText), 'utf8'));
  }
  const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    alg: 'aes-256-gcm',
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ct: ciphertext.toString('base64')
  };
}

export function decryptVaultPayload(envelope, masterKey, aadText = '') {
  if (!envelope || envelope.alg !== 'aes-256-gcm') {
    throw new Error('INVALID_VAULT_ENVELOPE');
  }
  const key = Buffer.isBuffer(masterKey) ? masterKey : deriveMasterKey(masterKey);
  const iv = Buffer.from(envelope.iv, 'base64');
  const tag = Buffer.from(envelope.tag, 'base64');
  const ct = Buffer.from(envelope.ct, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  if (aadText) {
    decipher.setAAD(Buffer.from(String(aadText), 'utf8'));
  }
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ct), decipher.final()]);
  return JSON.parse(plaintext.toString('utf8'));
}

// ============================================================================
// SSRF Guard (Blocks Private IPv4/IPv6, Loopback, Link-Local, Cloud Metadata)
// ============================================================================

function ipv4ToInt(ip) {
  const parts = ip.split('.').map((n) => Number.parseInt(n, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

export function isPrivateIp(host) {
  if (!host) return true;
  let cleaned = String(host).trim().toLowerCase();
  if (cleaned.startsWith('[') && cleaned.endsWith(']')) {
    cleaned = cleaned.slice(1, -1);
  }
  if (cleaned === 'localhost' || cleaned.endsWith('.localhost') || cleaned.endsWith('.internal') || cleaned.endsWith('.local')) {
    return true;
  }
  // IPv4-mapped IPv6 e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1
  if (cleaned.startsWith('::ffff:')) {
    const mapped = cleaned.slice(7);
    if (net.isIPv4(mapped)) {
      cleaned = mapped;
    } else if (/^[0-9a-f]{1,4}:[0-9a-f]{1,4}$/.test(mapped)) {
      const [hi, lo] = mapped.split(':').map((h) => Number.parseInt(h, 16));
      cleaned = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    }
  }
  const ipVer = net.isIP(cleaned);
  if (ipVer === 4) {
    const num = ipv4ToInt(cleaned);
    if (num === null) return true;
    const ranges = [
      [0x00000000, 0x00ffffff], // 0.0.0.0/8
      [0x0a000000, 0x0affffff], // 10.0.0.0/8
      [0x64400000, 0x647fffff], // 100.64.0.0/10 (CGNAT)
      [0x7f000000, 0x7fffffff], // 127.0.0.0/8 (Loopback)
      [0xa9fe0000, 0xa9feffff], // 169.254.0.0/16 (Link-Local / AWS/GCP/Azure Metadata)
      [0xac100000, 0xac1fffff], // 172.16.0.0/12
      [0xc0a80000, 0xc0a8ffff], // 192.168.0.0/16
      [0xe0000000, 0xffffffff]  // Multicast & Reserved
    ];
    return ranges.some(([start, end]) => num >= start && num <= end);
  }
  if (ipVer === 6) {
    if (cleaned === '::' || cleaned === '::1') return true;
    if (cleaned.startsWith('fc') || cleaned.startsWith('fd')) return true; // Unique local fc00::/7
    if (cleaned.startsWith('fe8') || cleaned.startsWith('fe9') || cleaned.startsWith('fea') || cleaned.startsWith('feb')) return true; // Link-local fe80::/10
    if (cleaned.startsWith('ff')) return true; // Multicast
  }
  return false;
}

export function assertSafeUrl(rawUrl, { allowPrivate = false, label = 'URL' } = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    const err = new Error(`Invalid ${label}`);
    err.code = 'INVALID_URL';
    err.statusCode = 400;
    throw err;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    const err = new Error(`${label} must use http or https protocol`);
    err.code = 'SSRF_PROTOCOL_BLOCKED';
    err.statusCode = 400;
    throw err;
  }
  if (parsed.username || parsed.password) {
    const err = new Error(`${label} must not contain embedded credentials`);
    err.code = 'SSRF_CREDENTIALS_BLOCKED';
    err.statusCode = 400;
    throw err;
  }
  if (!allowPrivate && isPrivateIp(parsed.hostname)) {
    const err = new Error(`${label} targets a private, loopback, or cloud-metadata host (${parsed.hostname})`);
    err.code = 'SSRF_PRIVATE_HOST_BLOCKED';
    err.statusCode = 400;
    throw err;
  }
  return parsed.toString();
}

// ============================================================================
// HMAC-SHA256 Webhook Signatures (Dual-Secret Rotation + Replay Protection)
// ============================================================================

export function signWebhookPayload(rawBody, secrets, timestampSec = Math.floor(Date.now() / 1000)) {
  const secretList = (Array.isArray(secrets) ? secrets : [secrets]).filter(Boolean);
  const sigParts = secretList.map((sec) => {
    const mac = crypto.createHmac('sha256', sec).update(`${timestampSec}.${rawBody}`).digest('hex');
    return `v1=${mac}`;
  });
  return {
    timestamp: timestampSec,
    header: `t=${timestampSec},${sigParts.join(',')}`
  };
}

export function verifyWebhookSignature(rawBody, signatureHeader, secret, { toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  if (!signatureHeader || !secret) return { valid: false, reason: 'MISSING_SIGNATURE_OR_SECRET' };
  const parts = String(signatureHeader).split(',').map((s) => s.trim());
  let timestamp = null;
  const sigs = [];
  for (const part of parts) {
    const [k, v] = part.split('=');
    if (k === 't') timestamp = Number.parseInt(v, 10);
    if (k === 'v1' && v) sigs.push(v);
  }
  if (!timestamp || !Number.isFinite(timestamp) || sigs.length === 0) {
    return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
  }
  if (Math.abs(nowSec - timestamp) > toleranceSec) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const expected = crypto.createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest('hex');
  const matched = sigs.some((sig) => safeEqual(sig, expected));
  return matched ? { valid: true, timestamp } : { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

// ============================================================================
// Signed Embeddable Customer Portal Tokens (Zero-Leakage Tenant Scope)
// ============================================================================

export function signPortalToken(payload, signingSecret) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', String(signingSecret)).update(body).digest('base64url');
  return `${body}.${sig}`;
}

export function verifyPortalToken(token, signingSecret, nowMs = Date.now()) {
  if (!token || typeof token !== 'string') return { valid: false, reason: 'MISSING_TOKEN' };
  const idx = token.lastIndexOf('.');
  if (idx <= 0) return { valid: false, reason: 'MALFORMED_TOKEN' };
  const body = token.slice(0, idx);
  const sig = token.slice(idx + 1);
  const expected = crypto.createHmac('sha256', String(signingSecret)).update(body).digest('base64url');
  if (!safeEqual(sig, expected)) return { valid: false, reason: 'INVALID_SIGNATURE' };
  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (parsed.exp && nowMs > parsed.exp) {
      return { valid: false, reason: 'TOKEN_EXPIRED' };
    }
    if (!parsed.tenantId) {
      return { valid: false, reason: 'MISSING_TENANT_SCOPE' };
    }
    return { valid: true, payload: parsed };
  } catch {
    return { valid: false, reason: 'CORRUPT_PAYLOAD' };
  }
}

// ============================================================================
// Scoped RBAC API Tokens
// ============================================================================

export const TOKEN_SCOPES = ['admin', 'proxy', 'audit'];

export function createApiTokenRecord({ name, scope = 'proxy', tenantId = null, expiresAt = null }) {
  if (!TOKEN_SCOPES.includes(scope)) {
    throw new Error(`Invalid token scope: ${scope}`);
  }
  const prefixMap = { admin: 'pg_adm_', proxy: 'pg_pxy_', audit: 'pg_aud_' };
  const rawSecret = `${prefixMap[scope]}${crypto.randomBytes(20).toString('hex')}`;
  return {
    rawToken: rawSecret,
    record: {
      id: randomId('tok'),
      name: String(name || `${scope}-token`).trim(),
      scope,
      tenantId: scope === 'admin' ? null : (tenantId || null),
      prefix: rawSecret.slice(0, 14),
      tokenHash: sha256Hex(rawSecret),
      createdAt: new Date().toISOString(),
      expiresAt: expiresAt || null,
      revokedAt: null,
      lastUsedAt: null
    }
  };
}

// ============================================================================
// Tamper-Evident SHA-256 Governance Audit Chain
// ============================================================================

export function computeAuditHash(entry, prevHash) {
  const material = canonicalJson({
    seq: entry.seq,
    id: entry.id,
    ts: entry.ts,
    tenantId: entry.tenantId,
    action: entry.action,
    actor: entry.actor,
    decision: entry.decision,
    summary: entry.summary,
    metadata: entry.metadata,
    prevHash: prevHash || 'GENESIS'
  });
  return sha256Hex(material);
}

export function verifyAuditChain(entries) {
  if (!Array.isArray(entries)) {
    return { valid: false, total: 0, brokenAt: 0, reason: 'INVALID_CHAIN_ARRAY' };
  }
  let expectedPrev = 'GENESIS';
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        total: entries.length,
        brokenAt: i,
        entryId: entry.id,
        reason: `PREV_HASH_MISMATCH_AT_SEQ_${entry.seq}`
      };
    }
    const recomputed = computeAuditHash(entry, expectedPrev);
    if (!safeEqual(recomputed, entry.hash)) {
      return {
        valid: false,
        total: entries.length,
        brokenAt: i,
        entryId: entry.id,
        reason: `HASH_TAMPERED_AT_SEQ_${entry.seq}`
      };
    }
    expectedPrev = entry.hash;
  }
  return {
    valid: true,
    total: entries.length,
    headHash: entries.length ? entries[entries.length - 1].hash : 'GENESIS',
    brokenAt: null,
    reason: null
  };
}

// ============================================================================
// Zero-ReDoS Custom Pattern Guard
// ============================================================================

export function compileSafeRegex(pattern, flags = 'gi') {
  const src = String(pattern || '');
  if (!src || src.length > 200) {
    throw new Error('Custom regex pattern must be 1–200 characters');
  }
  // Reject nested quantifiers e.g. (a+)+, (.*)*, (a|aa)+ that trigger catastrophic backtracking
  if (/\([^)]*[+*?][^)]*\)[+*?{]/.test(src) || /(\.\*){2,}/.test(src)) {
    throw new Error('Unsafe regex rejected (potential ReDoS nested quantifier)');
  }
  const cleanFlags = [...new Set(String(flags || 'gi').replace(/[^gimsu]/g, ''))].join('');
  return new RegExp(src, cleanFlags);
}
