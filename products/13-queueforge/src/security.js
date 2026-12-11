import crypto from 'node:crypto';
import net from 'node:net';

export const TOKEN_SCOPES = [
  'jobs:enqueue',
  'jobs:work',
  'jobs:read',
  'dlq:replay',
  'workflows:write',
  'workflows:read',
  'schedules:write',
  'queues:write',
  'webhooks:write',
  'audit:read',
  'admin'
];

export function randomId(prefix = 'id') {
  return `${prefix}_${crypto.randomBytes(9).toString('hex')}`;
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input)).digest('hex');
}

export function hmacSha256Hex(secret, payload) {
  return crypto.createHmac('sha256', String(secret)).update(String(payload)).digest('hex');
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
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function computeAuditHash(entry, prevHash = 'GENESIS') {
  const material = {
    seq: entry.seq,
    id: entry.id,
    ts: entry.ts,
    tenantId: entry.tenantId ?? null,
    action: entry.action,
    actor: entry.actor,
    resourceType: entry.resourceType ?? null,
    resourceId: entry.resourceId ?? null,
    summary: entry.summary ?? '',
    metadata: entry.metadata ?? {},
    prevHash
  };
  return sha256Hex(canonicalJson(material));
}

export function verifyAuditChain(auditLog = []) {
  let prevHash = 'GENESIS';
  for (let i = 0; i < auditLog.length; i += 1) {
    const entry = auditLog[i];
    if (entry.seq !== i + 1) {
      return {
        valid: false,
        totalEntries: auditLog.length,
        brokenAtSeq: entry.seq ?? i + 1,
        reason: `Sequence mismatch at index ${i}: expected ${i + 1}, got ${entry.seq}`
      };
    }
    if (!safeEqual(entry.prevHash, prevHash)) {
      return {
        valid: false,
        totalEntries: auditLog.length,
        brokenAtSeq: entry.seq,
        reason: `prevHash mismatch at seq ${entry.seq}`
      };
    }
    const expectedHash = computeAuditHash(entry, prevHash);
    if (!safeEqual(entry.hash, expectedHash)) {
      return {
        valid: false,
        totalEntries: auditLog.length,
        brokenAtSeq: entry.seq,
        reason: `Content hash mismatch at seq ${entry.seq}`
      };
    }
    prevHash = entry.hash;
  }
  return {
    valid: true,
    totalEntries: auditLog.length,
    headHash: auditLog.length > 0 ? auditLog[auditLog.length - 1].hash : 'GENESIS'
  };
}

function isPrivateIpv4(ip) {
  const parts = ip.split('.').map((n) => Number.parseInt(n, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // Cloud metadata / link-local
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a >= 224) return true; // Multicast / reserved
  return false;
}

function isPrivateIpv6(ip) {
  const normalized = ip.toLowerCase();
  if (normalized === '::1' || normalized === '::') return true;
  if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true; // ULA
  if (normalized.startsWith('fe8') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) {
    return true; // Link-local
  }
  if (normalized.startsWith('::ffff:')) {
    const mapped = normalized.slice('::ffff:'.length);
    if (net.isIPv4(mapped)) return isPrivateIpv4(mapped);
  }
  return false;
}

export function assertSafeUrl(rawUrl, { allowPrivate = false } = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl));
  } catch {
    const err = new Error('Invalid URL format');
    err.statusCode = 400;
    err.code = 'INVALID_URL';
    throw err;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    const err = new Error(`Unsupported URL protocol: ${parsed.protocol}`);
    err.statusCode = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }

  if (parsed.username || parsed.password) {
    const err = new Error('Credentials in webhook URL are not permitted');
    err.statusCode = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!allowPrivate) {
    const blockedHosts = new Set([
      'localhost',
      '127.0.0.1',
      '0.0.0.0',
      '::1',
      'metadata.google.internal',
      'metadata.goog',
      'instance-data',
      '169.254.169.254'
    ]);
    if (
      blockedHosts.has(host) ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host.endsWith('.localhost')
    ) {
      const err = new Error(`Blocked SSRF target host: ${host}`);
      err.statusCode = 400;
      err.code = 'SSRF_BLOCKED';
      throw err;
    }
    const ipType = net.isIP(host);
    if (ipType === 4 && isPrivateIpv4(host)) {
      const err = new Error(`Blocked private IPv4 target: ${host}`);
      err.statusCode = 400;
      err.code = 'SSRF_BLOCKED';
      throw err;
    }
    if (ipType === 6 && isPrivateIpv6(host)) {
      const err = new Error(`Blocked private IPv6 target: ${host}`);
      err.statusCode = 400;
      err.code = 'SSRF_BLOCKED';
      throw err;
    }
  }
  return parsed.toString();
}

export function createApiTokenRecord({
  name,
  role = 'worker',
  scopes = null,
  allowedQueues = null,
  tenantId = null,
  expiresAt = null,
  createdBy = 'admin'
} = {}) {
  const prefixMap = {
    admin: 'qf_adm_',
    worker: 'qf_wrk_',
    readonly: 'qf_pub_'
  };
  const defaultScopes = {
    admin: ['admin'],
    worker: ['jobs:enqueue', 'jobs:work', 'jobs:read', 'workflows:read'],
    readonly: ['jobs:read', 'workflows:read']
  };
  const tokenPrefix = prefixMap[role] || 'qf_wrk_';
  const rawToken = `${tokenPrefix}${crypto.randomBytes(24).toString('hex')}`;
  const resolvedScopes = Array.isArray(scopes) && scopes.length > 0 ? scopes : defaultScopes[role] || defaultScopes.worker;

  const record = {
    id: randomId('tok'),
    name: String(name || 'Unnamed Token').slice(0, 120),
    role,
    prefix: rawToken.slice(0, 15),
    tokenHash: sha256Hex(rawToken),
    scopes: [...new Set(resolvedScopes)],
    allowedQueues: Array.isArray(allowedQueues) && allowedQueues.length > 0 ? [...new Set(allowedQueues)] : null,
    tenantId: tenantId || null,
    revoked: false,
    revokedAt: null,
    expiresAt: expiresAt || null,
    createdAt: new Date().toISOString(),
    createdBy,
    lastUsedAt: null
  };

  return { token: rawToken, record };
}

export function hasScope(auth, requiredScope) {
  if (!auth) return false;
  if (auth.isMasterAdmin) return true;
  if (Array.isArray(auth.scopes) && auth.scopes.includes('admin')) return true;
  return Array.isArray(auth.scopes) && auth.scopes.includes(requiredScope);
}

export function isQueueAllowedForAuth(auth, queueName) {
  if (!auth || auth.isMasterAdmin) return true;
  if (Array.isArray(auth.scopes) && auth.scopes.includes('admin')) return true;
  if (!auth.allowedQueues || auth.allowedQueues.length === 0) return true;
  return auth.allowedQueues.includes(queueName);
}

function b64urlEncode(str) {
  return Buffer.from(str, 'utf8').toString('base64url');
}

function b64urlDecode(str) {
  return Buffer.from(str, 'base64url').toString('utf8');
}

export function signPortalToken(secret, { tenantId, label = 'Workflow Status', ttlSeconds = 86400 * 7 } = {}) {
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = {
    tid: String(tenantId || 'default'),
    lbl: String(label || 'Workflow Status').slice(0, 100),
    iat: nowSec,
    exp: nowSec + Math.max(60, Number(ttlSeconds) || 86400)
  };
  const encoded = b64urlEncode(JSON.stringify(payload));
  const sig = hmacSha256Hex(secret, `qf-portal-v1.${encoded}`);
  return `qfp1.${encoded}.${sig}`;
}

export function verifyPortalToken(secret, token, nowMs = Date.now()) {
  if (typeof token !== 'string' || !token.startsWith('qfp1.')) {
    return { valid: false, reason: 'Malformed portal token' };
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    return { valid: false, reason: 'Invalid portal token structure' };
  }
  const [, encoded, sig] = parts;
  const expectedSig = hmacSha256Hex(secret, `qf-portal-v1.${encoded}`);
  if (!safeEqual(sig, expectedSig)) {
    return { valid: false, reason: 'Invalid portal token signature' };
  }
  let payload;
  try {
    payload = JSON.parse(b64urlDecode(encoded));
  } catch {
    return { valid: false, reason: 'Corrupt portal token payload' };
  }
  const nowSec = Math.floor(nowMs / 1000);
  if (typeof payload.exp !== 'number' || nowSec > payload.exp) {
    return { valid: false, reason: 'Portal token expired' };
  }
  return { valid: true, payload };
}

export function signWebhookHeader(secret, rawBody, timestampSec = Math.floor(Date.now() / 1000), prevSecret = null) {
  const signedPayload = `${timestampSec}.${rawBody}`;
  const v1 = hmacSha256Hex(secret, signedPayload);
  const parts = [`t=${timestampSec}`, `v1=${v1}`];
  if (prevSecret) {
    parts.push(`v1_prev=${hmacSha256Hex(prevSecret, signedPayload)}`);
  }
  return parts.join(',');
}

export function verifyWebhookSignature(rawBody, headerValue, secret, { toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  if (!headerValue || !secret) return { valid: false, reason: 'Missing signature header or secret' };
  const tokens = String(headerValue).split(',').map((s) => s.trim());
  let ts = null;
  const sigs = [];
  for (const token of tokens) {
    const idx = token.indexOf('=');
    if (idx === -1) continue;
    const key = token.slice(0, idx);
    const val = token.slice(idx + 1);
    if (key === 't') ts = Number.parseInt(val, 10);
    if (key === 'v1' || key === 'v1_prev') sigs.push(val);
  }
  if (!Number.isFinite(ts) || sigs.length === 0) {
    return { valid: false, reason: 'Malformed signature header' };
  }
  if (Math.abs(nowSec - ts) > toleranceSec) {
    return { valid: false, reason: 'Signature timestamp outside tolerance window' };
  }
  const expected = hmacSha256Hex(secret, `${ts}.${rawBody}`);
  const matched = sigs.some((sig) => safeEqual(sig, expected));
  return matched ? { valid: true, timestamp: ts } : { valid: false, reason: 'Signature mismatch' };
}

export function sanitizeErrorString(err) {
  if (!err) return 'Unknown error';
  if (typeof err === 'string') return err.slice(0, 2000);
  const msg = err.message || String(err);
  const stack = err.stack ? `\n${err.stack}` : '';
  return `${msg}${stack}`.slice(0, 4000);
}
