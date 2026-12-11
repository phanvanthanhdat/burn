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

export function generateId(prefix = 'cf', bytes = 8) {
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

export function isValidHexColor(value) {
  return typeof value === 'string' && /^#[0-9a-fA-F]{6}$/.test(value.trim());
}

export function isValidEmail(value) {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (trimmed.length < 3 || trimmed.length > 254) return false;
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(trimmed);
}

export function validateIanaTimeZone(tz) {
  if (typeof tz !== 'string' || !tz.trim() || tz.length > 64) {
    return { valid: false, error: 'Timezone must be a valid IANA identifier' };
  }
  const trimmed = tz.trim();
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: trimmed });
    return { valid: true, timeZone: trimmed };
  } catch {
    return { valid: false, error: `Unsupported IANA timezone "${trimmed}"` };
  }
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

function inCidr4(ipInt, baseStr, prefixLen) {
  const base = ipv4ToInt(baseStr);
  if (base === null) return false;
  const mask = prefixLen === 0 ? 0 : (0xffffffff << (32 - prefixLen)) >>> 0;
  return (ipInt & mask) === (base & mask);
}

export function isPrivateOrReservedIp(ip) {
  if (!ip) return true;
  const clean = String(ip).trim().replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  const ipType = net.isIP(clean);
  if (ipType === 4) {
    const intVal = ipv4ToInt(clean);
    if (intVal === null) return true;
    const blockedCidrs = [
      ['0.0.0.0', 8],
      ['10.0.0.0', 8],
      ['100.64.0.0', 10],
      ['127.0.0.0', 8],
      ['169.254.0.0', 16],
      ['172.16.0.0', 12],
      ['192.0.0.0', 24],
      ['192.0.2.0', 24],
      ['192.168.0.0', 16],
      ['198.18.0.0', 15],
      ['224.0.0.0', 4],
      ['240.0.0.0', 4]
    ];
    return blockedCidrs.some(([base, bits]) => inCidr4(intVal, base, bits));
  }
  if (ipType === 6) {
    if (clean === '::' || clean === '::1') return true;
    if (clean.startsWith('fc') || clean.startsWith('fd')) return true;
    if (clean.startsWith('fe8') || clean.startsWith('fe9') || clean.startsWith('fea') || clean.startsWith('feb')) {
      return true;
    }
    if (clean.startsWith('ff')) return true;
    const v4Mapped = clean.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (v4Mapped) return isPrivateOrReservedIp(v4Mapped[1]);
    const v4MappedHex = clean.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (v4MappedHex) {
      const hi = parseInt(v4MappedHex[1], 16);
      const lo = parseInt(v4MappedHex[2], 16);
      const ip4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
      return isPrivateOrReservedIp(ip4);
    }
    return false;
  }
  return false;
}

export function assertSafeWebhookUrl(rawUrl, options = {}) {
  const { allowLoopback = false } = options;
  const base = validateHttpUrl(rawUrl);
  if (!base.valid) return { safe: false, error: base.error };

  const host = base.parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const isLoopbackHost =
    host === 'localhost' ||
    host === '127.0.0.1' ||
    host === '::1' ||
    host.endsWith('.localhost');

  if (allowLoopback && isLoopbackHost) {
    return { safe: true, url: base.url, parsed: base.parsed };
  }

  const forbiddenHostnames = new Set([
    'localhost',
    'metadata.google.internal',
    'metadata',
    'instance-data',
    '169.254.169.254'
  ]);
  if (
    forbiddenHostnames.has(host) ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    return { safe: false, error: `SSRF blocked: forbidden internal or metadata host "${host}"` };
  }

  if (net.isIP(host) && isPrivateOrReservedIp(host)) {
    return { safe: false, error: `SSRF blocked: private or reserved IP address "${host}"` };
  }

  if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) {
    return { safe: false, error: 'SSRF blocked: numeric/hex obfuscated hostnames are forbidden' };
  }

  return { safe: true, url: base.url, parsed: base.parsed };
}

function b64urlEncode(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function b64urlDecode(str) {
  const pad = (4 - (str.length % 4)) % 4;
  const normalized = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(pad);
  return Buffer.from(normalized, 'base64');
}

export function signToken(payload, secret, options = {}) {
  const { prefix = 'cf_tok', ttlSeconds = 86400 * 30, nowMs = Date.now() } = options;
  const iat = Math.floor(nowMs / 1000);
  const exp = iat + Math.max(60, Math.floor(ttlSeconds));
  const jti = payload.jti || generateId('jti', 8);
  const body = sanitizePlainObject({ ...payload, jti, iat, exp });
  const encoded = b64urlEncode(JSON.stringify(body));
  const sig = b64urlEncode(crypto.createHmac('sha256', String(secret)).update(`${prefix}.${encoded}`).digest());
  return { token: `${prefix}_${encoded}.${sig}`, jti, iat, exp, claims: body };
}

export function verifyToken(token, secret, options = {}) {
  const { expectedPrefix = 'cf_tok', revokedJtis = null, nowMs = Date.now() } = options;
  if (typeof token !== 'string' || !token.startsWith(`${expectedPrefix}_`)) {
    return { valid: false, code: 'INVALID_TOKEN', error: 'Malformed token prefix' };
  }
  const rest = token.slice(expectedPrefix.length + 1);
  const dotIdx = rest.lastIndexOf('.');
  if (dotIdx <= 0) {
    return { valid: false, code: 'INVALID_TOKEN', error: 'Malformed token structure' };
  }
  const encoded = rest.slice(0, dotIdx);
  const providedSig = rest.slice(dotIdx + 1);
  const expectedSig = b64urlEncode(
    crypto.createHmac('sha256', String(secret)).update(`${expectedPrefix}.${encoded}`).digest()
  );
  if (!timingSafeEqualStr(providedSig, expectedSig)) {
    return { valid: false, code: 'INVALID_SIGNATURE', error: 'Token signature mismatch' };
  }
  let claims;
  try {
    claims = sanitizePlainObject(JSON.parse(b64urlDecode(encoded).toString('utf8')));
  } catch {
    return { valid: false, code: 'INVALID_TOKEN', error: 'Token payload could not be decoded' };
  }
  const nowSec = Math.floor(nowMs / 1000);
  if (typeof claims.exp === 'number' && nowSec > claims.exp) {
    return { valid: false, code: 'TOKEN_EXPIRED', error: 'Token has expired' };
  }
  if (revokedJtis && claims.jti) {
    const isRevoked = revokedJtis instanceof Set
      ? revokedJtis.has(claims.jti)
      : Array.isArray(revokedJtis)
        ? revokedJtis.includes(claims.jti)
        : Boolean(revokedJtis[claims.jti]);
    if (isRevoked) {
      return { valid: false, code: 'TOKEN_REVOKED', error: 'Token has been revoked' };
    }
  }
  return { valid: true, claims };
}

export function signWebhookPayload(rawBody, primarySecret, previousSecret = null, timestampSec = null) {
  const ts = Number.isInteger(timestampSec) ? timestampSec : Math.floor(Date.now() / 1000);
  const payload = `${ts}.${rawBody}`;
  const v1 = crypto.createHmac('sha256', String(primarySecret)).update(payload).digest('hex');
  const parts = [`t=${ts}`, `v1=${v1}`];
  if (previousSecret) {
    const v1Prev = crypto.createHmac('sha256', String(previousSecret)).update(payload).digest('hex');
    parts.push(`v1_prev=${v1Prev}`);
  }
  return { timestamp: ts, header: parts.join(','), signature: v1 };
}

export function verifyWebhookSignature(rawBody, signatureHeader, secrets, options = {}) {
  const { toleranceSeconds = 300, nowSeconds = Math.floor(Date.now() / 1000) } = options;
  if (typeof signatureHeader !== 'string' || !signatureHeader.trim()) {
    return { valid: false, error: 'Missing X-CalForge-Signature header' };
  }
  const tokens = signatureHeader.split(',').map((s) => s.trim()).filter(Boolean);
  let ts = null;
  const sigs = [];
  for (const part of tokens) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (k === 't') ts = Number(v);
    if (k === 'v1' || k === 'v1_prev') sigs.push(v);
  }
  if (!Number.isInteger(ts) || sigs.length === 0) {
    return { valid: false, error: 'Invalid signature header format' };
  }
  if (Math.abs(nowSeconds - ts) > toleranceSeconds) {
    return { valid: false, error: `Signature timestamp outside ${toleranceSeconds}s replay window` };
  }
  const secretList = (Array.isArray(secrets) ? secrets : [secrets]).filter(Boolean);
  const payload = `${ts}.${rawBody}`;
  for (const sec of secretList) {
    const expected = crypto.createHmac('sha256', String(sec)).update(payload).digest('hex');
    if (sigs.some((s) => timingSafeEqualStr(s, expected))) {
      return { valid: true, timestamp: ts };
    }
  }
  return { valid: false, error: 'Webhook HMAC signature verification failed' };
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v)).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function appendAuditEntry(auditLog, entry) {
  const prevHash = auditLog.length > 0 ? auditLog[auditLog.length - 1].hash : 'GENESIS';
  const seq = auditLog.length + 1;
  const base = {
    seq,
    id: generateId('aud', 6),
    timestamp: entry.timestamp || new Date().toISOString(),
    workspaceId: entry.workspaceId || null,
    actor: entry.actor || 'system',
    action: entry.action || 'unknown',
    entityType: entry.entityType || 'system',
    entityId: entry.entityId || null,
    details: sanitizePlainObject(entry.details || {}),
    prevHash
  };
  const hash = sha256Hex(canonicalJson(base));
  const record = { ...base, hash };
  auditLog.push(record);
  return record;
}

export function verifyAuditChain(auditLog) {
  if (!Array.isArray(auditLog)) {
    return { valid: false, checked: 0, brokenAt: 0, reason: 'Audit log is not an array' };
  }
  let expectedPrev = 'GENESIS';
  for (let i = 0; i < auditLog.length; i++) {
    const rec = auditLog[i];
    if (rec.seq !== i + 1) {
      return { valid: false, checked: i, brokenAt: i, reason: `Sequence mismatch at index ${i}` };
    }
    if (rec.prevHash !== expectedPrev) {
      return { valid: false, checked: i, brokenAt: i, reason: `Previous hash mismatch at seq ${rec.seq}` };
    }
    const { hash, ...rest } = rec;
    const recomputed = sha256Hex(canonicalJson(rest));
    if (!timingSafeEqualStr(recomputed, String(hash || ''))) {
      return { valid: false, checked: i, brokenAt: i, reason: `Hash tamper detected at seq ${rec.seq}` };
    }
    expectedPrev = hash;
  }
  return {
    valid: true,
    checked: auditLog.length,
    headHash: auditLog.length > 0 ? auditLog[auditLog.length - 1].hash : 'GENESIS'
  };
}
