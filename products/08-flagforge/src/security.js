import crypto from 'node:crypto';
import net from 'node:net';

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input)).digest('hex');
}

export function hmacSha256Hex(secret, payload) {
  return crypto.createHmac('sha256', String(secret)).update(String(payload)).digest('hex');
}

export function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a ?? ''), 'utf8');
  const bufB = Buffer.from(String(b ?? ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function generateRandomToken(prefix = 'ff_sdk_', bytes = 24) {
  return `${prefix}${crypto.randomBytes(bytes).toString('hex')}`;
}

/**
 * SSRF Protection for outbound webhook URLs.
 * Blocks cloud metadata endpoints, RFC1918 private networks, loopback, and link-local hosts
 * unless allowPrivate is explicitly enabled (e.g. local test harness).
 */
export function validateWebhookUrl(rawUrl, { allowPrivate = false } = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl));
  } catch {
    return { ok: false, reason: 'Invalid URL format' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, reason: 'Only http:// and https:// schemes are permitted' };
  }

  const host = parsed.hostname.toLowerCase();
  if (!allowPrivate) {
    if (
      host === 'localhost' ||
      host.endsWith('.localhost') ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host === 'metadata.google.internal' ||
      host === '0.0.0.0'
    ) {
      return { ok: false, reason: `Blocked private/internal hostname: ${host}` };
    }

    const stripped = host.replace(/^\[|\]$/g, '');
    const ipVersion = net.isIP(stripped);
    if (ipVersion === 4 && isPrivateIPv4(stripped)) {
      return { ok: false, reason: `Blocked private/metadata IPv4 address: ${stripped}` };
    }
    if (ipVersion === 6 && isPrivateIPv6(stripped)) {
      return { ok: false, reason: `Blocked private/loopback IPv6 address: ${stripped}` };
    }
  }

  return { ok: true, url: parsed.toString() };
}

function isPrivateIPv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

function isPrivateIPv6(ip) {
  const lower = ip.toLowerCase();
  if (lower === '::1' || lower === '::') return true;
  if (lower.startsWith('fc') || lower.startsWith('fd')) return true;
  if (lower.startsWith('fe8') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) return true;
  if (lower.startsWith('::ffff:')) {
    const v4 = lower.slice(7);
    if (net.isIP(v4) === 4) return isPrivateIPv4(v4);
  }
  return false;
}

export function extractCredential(req, urlObj = null) {
  const xKey = req.headers['x-api-key'];
  if (typeof xKey === 'string' && xKey.trim()) return xKey.trim();
  const sdkKey = req.headers['x-sdk-key'];
  if (typeof sdkKey === 'string' && sdkKey.trim()) return sdkKey.trim();
  const auth = req.headers.authorization;
  if (typeof auth === 'string' && auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  // EventSource in browsers cannot set custom headers, so SSE stream allows ?sdkKey= or ?apiKey=
  if (urlObj) {
    const qKey = urlObj.searchParams.get('sdkKey') || urlObj.searchParams.get('apiKey');
    if (qKey && qKey.trim()) return qKey.trim();
  }
  return '';
}

/**
 * Authenticates Admin API Key, Server SDK Key (`ff_sdk_...`), or Client Public Key (`ff_pub_...`).
 */
export function authenticateRequest(req, adminApiKey, store, urlObj = null) {
  const cred = extractCredential(req, urlObj);
  if (!cred) {
    return { authenticated: false, error: 'Missing API key or SDK key' };
  }

  if (timingSafeEqualStr(cred, adminApiKey)) {
    return {
      authenticated: true,
      role: 'admin',
      actor: 'admin',
      keyRecord: null
    };
  }

  if (cred.startsWith('ff_sdk_') || cred.startsWith('ff_pub_')) {
    const hash = sha256Hex(cred);
    const keyRecord = store.findSdkKeyByHash(hash);
    if (!keyRecord) {
      return { authenticated: false, error: 'Invalid SDK key' };
    }
    if (keyRecord.revokedAt) {
      return { authenticated: false, error: 'SDK key has been revoked' };
    }
    if (keyRecord.expiresAt && new Date(keyRecord.expiresAt).getTime() <= Date.now()) {
      return { authenticated: false, error: 'SDK key has expired' };
    }
    store.recordSdkKeyUsage(keyRecord.id);
    return {
      authenticated: true,
      role: keyRecord.type === 'client' ? 'client_sdk' : 'server_sdk',
      actor: `${keyRecord.type}_key:${keyRecord.name}`,
      keyRecord
    };
  }

  return { authenticated: false, error: 'Unauthorized credential' };
}

/**
 * Checks permission & environment scope for authenticated principal.
 */
export function authorizeAccess(auth, { environment = null, requireAdmin = false, allowClientSdk = false } = {}) {
  if (!auth || !auth.authenticated) {
    return { allowed: false, reason: 'Unauthenticated' };
  }
  if (auth.role === 'admin') {
    return { allowed: true };
  }
  if (requireAdmin) {
    return { allowed: false, reason: 'Admin API key required for management operations' };
  }
  if (auth.role === 'client_sdk' && !allowClientSdk) {
    return { allowed: false, reason: 'Client public key (ff_pub_) cannot access server-only ruleset snapshots' };
  }
  const rec = auth.keyRecord;
  if (environment && rec.environment && rec.environment !== '*' && rec.environment !== environment) {
    return { allowed: false, reason: `SDK key is scoped to environment "${rec.environment}"` };
  }
  return { allowed: true };
}

export function createRateLimiter({ windowMs = 60_000, max = 120 } = {}) {
  const buckets = new Map();
  return function checkLimit(key) {
    const now = Date.now();
    const cutoff = now - windowMs;
    const arr = (buckets.get(key) || []).filter((ts) => ts > cutoff);
    if (arr.length >= max) {
      buckets.set(key, arr);
      return { allowed: false, remaining: 0, retryAfterSec: Math.ceil((arr[0] + windowMs - now) / 1000) };
    }
    arr.push(now);
    buckets.set(key, arr);
    return { allowed: true, remaining: max - arr.length, retryAfterSec: 0 };
  };
}

export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function csvCell(value) {
  let str = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}
