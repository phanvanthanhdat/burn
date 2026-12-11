import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';

export const TOKEN_ROLES = Object.freeze({
  ADMIN: 'admin',
  TRIGGER: 'trigger',
  SUBSCRIBER: 'subscriber',
  OBSERVER: 'observer'
});

const ROLE_PREFIX = Object.freeze({
  admin: 'nf_adm_',
  trigger: 'nf_trg_',
  subscriber: 'nf_sub_',
  observer: 'nf_obs_'
});

export function generateId(prefix = 'nf') {
  return `${prefix}_${crypto.randomBytes(8).toString('hex')}`;
}

export function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value ?? ''), 'utf8').digest('hex');
}

export function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function generateApiToken(role = TOKEN_ROLES.TRIGGER) {
  const prefix = ROLE_PREFIX[role] || 'nf_trg_';
  const raw = `${prefix}${crypto.randomBytes(24).toString('base64url')}`;
  return {
    token: raw,
    tokenHash: sha256Hex(raw),
    tokenPrefix: raw.slice(0, 14) + '...'
  };
}

export function maskSecret(secret) {
  if (!secret || typeof secret !== 'string') return '';
  if (secret.length <= 6) return '******';
  return `${secret.slice(0, 3)}****${secret.slice(-4)}`;
}

// AES-256-GCM envelope for provider credentials
function deriveKey(masterSecret) {
  return crypto.createHash('sha256').update(String(masterSecret || 'notifyforge-default-master-key'), 'utf8').digest();
}

export function encryptSecret(plaintext, masterSecret, aad = 'provider-secret') {
  if (!plaintext) return null;
  const key = deriveKey(masterSecret);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(String(aad), 'utf8'));
  const enc = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `enc:v1:${iv.toString('base64url')}:${tag.toString('base64url')}:${enc.toString('base64url')}`;
}

export function decryptSecret(envelope, masterSecret, aad = 'provider-secret') {
  if (!envelope || typeof envelope !== 'string') return '';
  if (!envelope.startsWith('enc:v1:')) return envelope;
  const parts = envelope.split(':');
  if (parts.length !== 5) throw new Error('Invalid encrypted secret envelope');
  const [, , ivB64, tagB64, dataB64] = parts;
  const key = deriveKey(masterSecret);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivB64, 'base64url'));
  decipher.setAAD(Buffer.from(String(aad), 'utf8'));
  decipher.setAuthTag(Buffer.from(tagB64, 'base64url'));
  const dec = Buffer.concat([decipher.update(Buffer.from(dataB64, 'base64url')), decipher.final()]);
  return dec.toString('utf8');
}

// Dual-Secret HMAC-SHA256 Webhook Signing & Verification
export function signWebhookPayload(rawBody, secret, timestampSec = Math.floor(Date.now() / 1000), secondarySecret = null) {
  const ts = String(timestampSec);
  const bodyStr = typeof rawBody === 'string' ? rawBody : JSON.stringify(rawBody);
  const signedContent = `${ts}.${bodyStr}`;
  const sigs = [];
  if (secret) {
    const sig1 = crypto.createHmac('sha256', secret).update(signedContent, 'utf8').digest('hex');
    sigs.push(`v1=${sig1}`);
  }
  if (secondarySecret) {
    const sig2 = crypto.createHmac('sha256', secondarySecret).update(signedContent, 'utf8').digest('hex');
    sigs.push(`v1=${sig2}`);
  }
  return {
    timestamp: ts,
    signature: sigs.join(',')
  };
}

export function verifyWebhookSignature(rawBody, signatureHeader, timestampHeader, secrets, toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000)) {
  if (!signatureHeader || !timestampHeader) {
    return { valid: false, reason: 'MISSING_HEADERS' };
  }
  const ts = Number(timestampHeader);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > toleranceSec) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const bodyStr = typeof rawBody === 'string' ? rawBody : JSON.stringify(rawBody);
  const signedContent = `${timestampHeader}.${bodyStr}`;
  const candidateSigs = String(signatureHeader)
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.startsWith('v1='))
    .map((s) => s.slice(3));

  if (candidateSigs.length === 0) {
    return { valid: false, reason: 'INVALID_SIGNATURE_FORMAT' };
  }

  const secretList = Array.isArray(secrets) ? secrets.filter(Boolean) : [secrets].filter(Boolean);
  for (const sec of secretList) {
    const expected = crypto.createHmac('sha256', sec).update(signedContent, 'utf8').digest('hex');
    for (const sig of candidateSigs) {
      if (timingSafeEqualStr(sig, expected)) {
        return { valid: true, matchedSecretIndex: secretList.indexOf(sec) };
      }
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

// Signed Zero-Leakage Preference Portal & RFC 8058 One-Click Unsubscribe Tokens
export function createSignedPortalToken(payload, signingSecret, ttlSec = 86400 * 7) {
  const nowSec = Math.floor(Date.now() / 1000);
  const body = {
    ...payload,
    iat: nowSec,
    exp: nowSec + ttlSec
  };
  const encoded = Buffer.from(JSON.stringify(body), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', signingSecret).update(encoded, 'utf8').digest('base64url');
  return `nfp1.${encoded}.${sig}`;
}

export function verifySignedPortalToken(token, signingSecret, nowSec = Math.floor(Date.now() / 1000)) {
  if (!token || typeof token !== 'string') return { valid: false, reason: 'MISSING_TOKEN' };
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'nfp1') return { valid: false, reason: 'MALFORMED_TOKEN' };
  const [, encoded, sig] = parts;
  const expected = crypto.createHmac('sha256', signingSecret).update(encoded, 'utf8').digest('base64url');
  if (!timingSafeEqualStr(sig, expected)) {
    return { valid: false, reason: 'INVALID_SIGNATURE' };
  }
  let payload;
  try {
    payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, reason: 'CORRUPT_PAYLOAD' };
  }
  if (!payload || typeof payload.exp !== 'number' || nowSec > payload.exp) {
    return { valid: false, reason: 'TOKEN_EXPIRED' };
  }
  return { valid: true, payload };
}

// SSRF Guard: blocks loopback, private RFC1918, CGNAT, cloud metadata (169.254.169.254), IPv6 local/ULA
function isPrivateIPv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // AWS/GCP/Azure metadata & link-local
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a >= 224) return true; // Multicast & reserved
  return false;
}

function isPrivateIPv6(ip) {
  const lower = ip.toLowerCase();
  if (lower === '::1' || lower === '::') return true;
  if (lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) return true;
  if (lower.startsWith('::ffff:')) {
    const mapped = lower.slice(7);
    if (net.isIP(mapped) === 4) return isPrivateIPv4(mapped);
  }
  return false;
}

export function isBlockedIp(ip) {
  const family = net.isIP(ip);
  if (family === 4) return isPrivateIPv4(ip);
  if (family === 6) return isPrivateIPv6(ip);
  return true;
}

export async function validateOutboundUrl(rawUrl, options = {}) {
  const { allowPrivate = false, resolveDns = false } = options;
  let parsed;
  try {
    parsed = new URL(String(rawUrl));
  } catch {
    return { ok: false, reason: 'INVALID_URL' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, reason: 'DISALLOWED_SCHEME' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: 'EMBEDDED_CREDENTIALS_DISALLOWED' };
  }
  const hostname = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!hostname) return { ok: false, reason: 'EMPTY_HOST' };

  if (!allowPrivate) {
    const blockedHosts = new Set([
      'localhost',
      'metadata.google.internal',
      'metadata',
      'instance-data',
      '169.254.169.254',
      '0.0.0.0',
      '::1'
    ]);
    if (blockedHosts.has(hostname) || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
      return { ok: false, reason: 'SSRF_BLOCKED_HOST' };
    }
    if (net.isIP(hostname) && isBlockedIp(hostname)) {
      return { ok: false, reason: 'SSRF_BLOCKED_PRIVATE_IP' };
    }
    if (resolveDns && !net.isIP(hostname)) {
      try {
        const records = await dns.lookup(hostname, { all: true });
        for (const rec of records) {
          if (isBlockedIp(rec.address)) {
            return { ok: false, reason: 'SSRF_BLOCKED_DNS_IP' };
          }
        }
      } catch {
        return { ok: false, reason: 'DNS_LOOKUP_FAILED' };
      }
    }
  }
  return { ok: true, url: parsed.toString() };
}

// Tamper-Evident SHA-256 Audit Chain
function canonicalize(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`).join(',')}}`;
}

export function computeAuditHash(entry, prevHash) {
  const payload = canonicalize({
    id: entry.id,
    seq: entry.seq,
    timestamp: entry.timestamp,
    actor: entry.actor,
    action: entry.action,
    resourceType: entry.resourceType,
    resourceId: entry.resourceId,
    tenantId: entry.tenantId || 'default',
    details: entry.details || {},
    prevHash
  });
  return sha256Hex(payload);
}

export function appendAudit(state, { actor = 'system', action, resourceType, resourceId = '', tenantId = 'default', details = {} }) {
  if (!Array.isArray(state.auditLogs)) state.auditLogs = [];
  const last = state.auditLogs[state.auditLogs.length - 1];
  const prevHash = last ? last.hash : '0'.repeat(64);
  const entry = {
    id: generateId('aud'),
    seq: last ? last.seq + 1 : 1,
    timestamp: new Date().toISOString(),
    actor,
    action,
    resourceType,
    resourceId: String(resourceId),
    tenantId,
    details,
    prevHash,
    hash: ''
  };
  entry.hash = computeAuditHash(entry, prevHash);
  state.auditLogs.push(entry);
  if (state.auditLogs.length > 5000) {
    state.auditLogs = state.auditLogs.slice(-5000);
  }
  return entry;
}

export function verifyAuditChain(auditLogs) {
  if (!Array.isArray(auditLogs) || auditLogs.length === 0) {
    return { valid: true, count: 0, headHash: '0'.repeat(64), brokenAt: null };
  }
  let expectedPrev = auditLogs[0].seq === 1 ? '0'.repeat(64) : auditLogs[0].prevHash;
  for (let i = 0; i < auditLogs.length; i++) {
    const entry = auditLogs[i];
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        count: auditLogs.length,
        headHash: auditLogs[auditLogs.length - 1].hash,
        brokenAt: { index: i, id: entry.id, seq: entry.seq, reason: 'PREV_HASH_MISMATCH' }
      };
    }
    const recomputed = computeAuditHash(entry, entry.prevHash);
    if (!timingSafeEqualStr(entry.hash, recomputed)) {
      return {
        valid: false,
        count: auditLogs.length,
        headHash: auditLogs[auditLogs.length - 1].hash,
        brokenAt: { index: i, id: entry.id, seq: entry.seq, reason: 'ENTRY_HASH_TAMPERED' }
      };
    }
    expectedPrev = entry.hash;
  }
  return {
    valid: true,
    count: auditLogs.length,
    headHash: auditLogs[auditLogs.length - 1].hash,
    brokenAt: null
  };
}
