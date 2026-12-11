import crypto from 'node:crypto';
import net from 'node:net';

export const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function isForbiddenKey(key) {
  return FORBIDDEN_KEYS.has(String(key));
}

export function sanitizePlainObject(input, depth = 0) {
  if (depth > 8 || input === null || typeof input !== 'object') return input;
  if (Array.isArray(input)) {
    return input.map((item) => sanitizePlainObject(item, depth + 1));
  }
  const out = {};
  for (const [k, v] of Object.entries(input)) {
    if (isForbiddenKey(k)) continue;
    out[k] = sanitizePlainObject(v, depth + 1);
  }
  return out;
}

export function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value), 'utf8').digest('hex');
}

export function generateId(prefix = 'pb', bytes = 8) {
  return `${prefix}_${crypto.randomBytes(bytes).toString('hex')}`;
}

export function slugify(input, maxLen = 64) {
  const cleaned = String(input || '')
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, maxLen);
  return cleaned || `item-${crypto.randomBytes(3).toString('hex')}`;
}

export function hashSecret(secret, saltHex = null) {
  const salt = saltHex ? Buffer.from(saltHex, 'hex') : crypto.randomBytes(16);
  const derived = crypto.scryptSync(String(secret), salt, 32, { N: 16384, r: 8, p: 1 });
  return `scrypt$${salt.toString('hex')}$${derived.toString('hex')}`;
}

export function verifySecret(secret, storedHash) {
  if (typeof secret !== 'string' || typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, saltHex, expectedHex] = parts;
  if (!saltHex || !expectedHex) return false;
  try {
    const derived = crypto.scryptSync(secret, Buffer.from(saltHex, 'hex'), 32, { N: 16384, r: 8, p: 1 });
    return timingSafeEqualStr(derived.toString('hex'), expectedHex);
  } catch {
    return false;
  }
}

export function isValidHexColor(value) {
  return typeof value === 'string' && /^#[0-9a-fA-F]{6}$/.test(value.trim());
}

export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function escapeXml(str) {
  return escapeHtml(str);
}

export function validateHttpUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return { valid: false, error: 'URL is required' };
  }
  const trimmed = rawUrl.trim();
  if (/[\r\n\u0000]/.test(trimmed)) {
    return { valid: false, error: 'URL contains forbidden control characters' };
  }
  if (trimmed.length > 2048) {
    return { valid: false, error: 'URL exceeds 2048 character limit' };
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, error: 'Invalid URL syntax' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { valid: false, error: `Unsupported protocol "${parsed.protocol}" (only http/https allowed)` };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, error: 'Credentials embedded in URL are forbidden' };
  }
  if (!parsed.hostname) {
    return { valid: false, error: 'URL must include a hostname' };
  }
  return { valid: true, url: parsed.toString(), parsed };
}

function ipv4ToInt(ip) {
  const parts = ip.split('.').map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) >>> 0) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function isPrivateIpv4(ip) {
  const num = ipv4ToInt(ip);
  if (num === null) return false;
  const ranges = [
    [0x00000000, 0x00ffffff],
    [0x0a000000, 0x0affffff],
    [0x64400000, 0x647fffff],
    [0x7f000000, 0x7fffffff],
    [0xa9fe0000, 0xa9feffff],
    [0xac100000, 0xac1fffff],
    [0xc0000000, 0xc00000ff],
    [0xc0a80000, 0xc0a8ffff],
    [0xc6120000, 0xc613ffff],
    [0xe0000000, 0xffffffff]
  ];
  return ranges.some(([start, end]) => num >= start && num <= end);
}

function isPrivateIpv6(rawIp) {
  const ip = rawIp.toLowerCase().replace(/^\[|\]$/g, '');
  if (ip === '::1' || ip === '::' || ip === '0:0:0:0:0:0:0:1') return true;
  if (ip.startsWith('fc') || ip.startsWith('fd') || ip.startsWith('fe8') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb')) {
    return true;
  }
  if (ip.startsWith('::ffff:')) {
    const v4 = ip.slice('::ffff:'.length);
    if (net.isIP(v4) === 4) return isPrivateIpv4(v4);
    const hexParts = v4.split(':');
    if (hexParts.length === 2) {
      const hi = parseInt(hexParts[0], 16);
      const lo = parseInt(hexParts[1], 16);
      if (Number.isFinite(hi) && Number.isFinite(lo)) {
        const reconstructed = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        return isPrivateIpv4(reconstructed);
      }
    }
  }
  return false;
}

const BLOCKED_HOSTS = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
  '169.254.169.254',
  '0.0.0.0'
]);

/**
 * SSRF guard for outbound webhook destinations.
 */
export function validateWebhookUrl(rawUrl, options = {}) {
  const base = validateHttpUrl(rawUrl);
  if (!base.valid) return base;
  if (options.allowPrivateWebhooks) return base;

  const host = base.parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (BLOCKED_HOSTS.has(host) || host.endsWith('.local') || host.endsWith('.internal') || host.endsWith('.localhost')) {
    return { valid: false, error: `SSRF guard blocked private/metadata host "${host}"` };
  }
  const ipType = net.isIP(host);
  if (ipType === 4 && isPrivateIpv4(host)) {
    return { valid: false, error: `SSRF guard blocked private/reserved IPv4 "${host}"` };
  }
  if (ipType === 6 && isPrivateIpv6(host)) {
    return { valid: false, error: `SSRF guard blocked private/reserved IPv6 "${host}"` };
  }
  if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) {
    return { valid: false, error: `SSRF guard blocked numeric IP obfuscation "${host}"` };
  }
  return base;
}

/**
 * Signed compact token helper (Base64URL payload + HMAC-SHA256 signature).
 */
export function signCompactToken(payload, secret) {
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', String(secret)).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifyCompactToken(token, secret, nowMs = Date.now()) {
  if (typeof token !== 'string' || !token.includes('.')) {
    return { valid: false, error: 'Malformed token' };
  }
  const parts = token.split('.');
  if (parts.length !== 2) return { valid: false, error: 'Invalid token structure' };
  const [encoded, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', String(secret)).update(encoded).digest('base64url');
  if (!timingSafeEqualStr(sig, expectedSig)) {
    return { valid: false, error: 'Invalid token signature' };
  }
  let payload;
  try {
    payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, error: 'Corrupt token payload' };
  }
  if (payload.exp && nowMs > payload.exp) {
    return { valid: false, error: 'Token expired', code: 'TOKEN_EXPIRED', payload };
  }
  return { valid: true, payload };
}

/**
 * Customer SSO compact token helper (HMAC-SHA256 signed by workspace ssoSecret).
 * Enables zero-password verified SaaS customer voting with trusted MRR/ARR weight.
 */
export function signCustomerSsoToken(customerClaims, ssoSecret, ttlMs = 3600 * 1000) {
  const now = Date.now();
  const payload = sanitizePlainObject({
    typ: 'pb_sso',
    jti: generateId('sso', 6),
    externalId: String(customerClaims.externalId || customerClaims.email || '').trim(),
    email: String(customerClaims.email || '').trim().toLowerCase(),
    name: String(customerClaims.name || '').trim().slice(0, 120),
    accountId: customerClaims.accountId ? String(customerClaims.accountId).trim() : null,
    accountName: customerClaims.accountName ? String(customerClaims.accountName).trim().slice(0, 120) : null,
    plan: customerClaims.plan ? String(customerClaims.plan).trim().toLowerCase() : null,
    mrrCents: Number.isInteger(customerClaims.mrrCents) && customerClaims.mrrCents >= 0 ? customerClaims.mrrCents : null,
    iat: now,
    exp: customerClaims.exp || now + ttlMs
  });
  return signCompactToken(payload, ssoSecret);
}

export function verifyCustomerSsoToken(token, ssoSecret, nowMs = Date.now()) {
  const res = verifyCompactToken(token, ssoSecret, nowMs);
  if (!res.valid) return res;
  if (res.payload?.typ !== 'pb_sso') {
    return { valid: false, error: 'Invalid SSO token type' };
  }
  if (!res.payload.email && !res.payload.externalId) {
    return { valid: false, error: 'SSO token requires email or externalId' };
  }
  return res;
}

/**
 * Scoped Workspace-Pinned RBAC API Key helpers.
 * Roles:
 *  - admin (pb_adm_): Full workspace & governance control
 *  - pm (pb_pm_): Product Manager — boards, posts, merges, RICE, roadmap, changelog
 *  - cs (pb_cs_): Customer Success / Sales — vote-on-behalf, customer accounts, comments
 *  - public (pb_pub_): Widget/Embed public read + submit + vote
 *  - observer (pb_obs_): Read-only analytics & reports
 */
export const ROLE_PREFIX = {
  admin: 'pb_adm_',
  pm: 'pb_pm_',
  cs: 'pb_cs_',
  public: 'pb_pub_',
  observer: 'pb_obs_'
};

export function createApiTokenRecord({
  name,
  role = 'pm',
  workspaceIds = [],
  createdBy = 'admin',
  nowIso = new Date().toISOString()
}) {
  const normalizedRole = ROLE_PREFIX[role] ? role : 'observer';
  const rawSecret = `${ROLE_PREFIX[normalizedRole]}${crypto.randomBytes(24).toString('hex')}`;
  const record = {
    id: generateId('tok', 6),
    name: String(name || `${normalizedRole} token`).slice(0, 100),
    role: normalizedRole,
    prefix: rawSecret.slice(0, 14),
    tokenHash: sha256Hex(rawSecret),
    workspaceIds: Array.isArray(workspaceIds) ? [...new Set(workspaceIds.map(String))] : [],
    revoked: false,
    createdBy,
    createdAt: nowIso,
    lastUsedAt: null
  };
  return { rawToken: rawSecret, record };
}

export function sanitizeTokenRecord(rec) {
  return {
    id: rec.id,
    name: rec.name,
    role: rec.role,
    prefix: rec.prefix,
    workspaceIds: rec.workspaceIds,
    revoked: Boolean(rec.revoked),
    createdBy: rec.createdBy,
    createdAt: rec.createdAt,
    lastUsedAt: rec.lastUsedAt
  };
}

/**
 * Tamper-evident SHA-256 Audit Chain.
 */
function canonicalAuditHash(entry) {
  const canonical = JSON.stringify({
    seq: entry.seq,
    ts: entry.ts,
    actor: entry.actor,
    action: entry.action,
    workspaceId: entry.workspaceId || null,
    targetId: entry.targetId || null,
    details: entry.details || {},
    prevHash: entry.prevHash
  });
  return sha256Hex(canonical);
}

export function appendAudit(
  auditLog,
  { actor = 'system', action, workspaceId = null, targetId = null, details = {}, ts = new Date().toISOString() }
) {
  const prev = auditLog.length > 0 ? auditLog[auditLog.length - 1] : null;
  const entry = {
    seq: prev ? prev.seq + 1 : 1,
    ts,
    actor: String(actor),
    action: String(action),
    workspaceId: workspaceId || null,
    targetId: targetId || null,
    details: sanitizePlainObject(details || {}),
    prevHash: prev ? prev.hash : 'GENESIS'
  };
  entry.hash = canonicalAuditHash(entry);
  auditLog.push(entry);
  return entry;
}

export function verifyAuditChain(auditLog) {
  if (!Array.isArray(auditLog)) {
    return { valid: false, checked: 0, error: 'Audit log is not an array' };
  }
  let expectedPrev = 'GENESIS';
  for (let i = 0; i < auditLog.length; i++) {
    const entry = auditLog[i];
    if (entry.seq !== i + 1) {
      return { valid: false, checked: i, brokenAt: i, error: `Sequence mismatch at index ${i}` };
    }
    if (entry.prevHash !== expectedPrev) {
      return { valid: false, checked: i, brokenAt: i, error: `Chain link broken at seq ${entry.seq}` };
    }
    const recomputed = canonicalAuditHash(entry);
    if (!timingSafeEqualStr(recomputed, String(entry.hash || ''))) {
      return { valid: false, checked: i, brokenAt: i, error: `Tampered payload detected at seq ${entry.seq}` };
    }
    expectedPrev = entry.hash;
  }
  return {
    valid: true,
    checked: auditLog.length,
    headHash: auditLog.length > 0 ? auditLog[auditLog.length - 1].hash : 'GENESIS'
  };
}
