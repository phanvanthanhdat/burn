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

export function generateRandomToken(prefix = 'cp_tok_', bytes = 24) {
  return `${prefix}${crypto.randomBytes(bytes).toString('hex')}`;
}

export function generatePingKey() {
  return `cp_ping_${crypto.randomBytes(16).toString('hex')}`;
}

export function slugify(input) {
  return String(input || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);
}

/**
 * SSRF Guard for outbound alert webhook URLs.
 * Blocks cloud metadata endpoints (169.254.169.254, metadata.google.internal),
 * RFC1918 private networks, loopback, CGNAT, and private IPv6 unless allowPrivate is true.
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
  const auth = req.headers.authorization;
  if (typeof auth === 'string' && auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  // EventSource in browsers cannot set custom headers, so SSE stream allows ?apiKey=
  if (urlObj) {
    const qKey = urlObj.searchParams.get('apiKey');
    if (qKey && qKey.trim()) return qKey.trim();
  }
  return '';
}

/**
 * Authenticates Admin API Key or Scoped API Token (`cp_tok_...`).
 */
export function authenticateRequest(req, adminApiKey, store, urlObj = null) {
  const cred = extractCredential(req, urlObj);
  if (!cred) {
    return { authenticated: false, error: 'Missing API key or token' };
  }

  if (timingSafeEqualStr(cred, adminApiKey)) {
    return {
      authenticated: true,
      role: 'admin',
      actor: 'admin',
      scopes: ['read', 'ping', 'manage', 'admin'],
      environment: '*',
      tokenRecord: null
    };
  }

  if (cred.startsWith('cp_tok_')) {
    const hash = sha256Hex(cred);
    const tokenRecord = store.findTokenByHash(hash);
    if (!tokenRecord) {
      return { authenticated: false, error: 'Invalid API token' };
    }
    if (tokenRecord.revokedAt) {
      return { authenticated: false, error: 'API token has been revoked' };
    }
    if (tokenRecord.expiresAt && new Date(tokenRecord.expiresAt).getTime() <= Date.now()) {
      return { authenticated: false, error: 'API token has expired' };
    }
    store.recordTokenUsage(tokenRecord.id);
    return {
      authenticated: true,
      role: 'scoped_token',
      actor: `token:${tokenRecord.name}`,
      scopes: Array.isArray(tokenRecord.scopes) ? tokenRecord.scopes : ['read'],
      environment: tokenRecord.environment || '*',
      tokenRecord
    };
  }

  return { authenticated: false, error: 'Unauthorized credential' };
}

/**
 * Checks required scope ('read' | 'ping' | 'manage' | 'admin') and environment boundary.
 */
export function authorizeAccess(auth, { scope = 'read', environment = null } = {}) {
  if (!auth || !auth.authenticated) {
    return { allowed: false, reason: 'Unauthenticated' };
  }
  if (auth.role === 'admin') {
    return { allowed: true };
  }
  if (scope === 'admin') {
    return { allowed: false, reason: 'Admin API key required for this operation' };
  }
  if (!auth.scopes.includes(scope) && !auth.scopes.includes('manage')) {
    return { allowed: false, reason: `Token lacks required "${scope}" scope` };
  }
  if (scope === 'manage' && !auth.scopes.includes('manage')) {
    return { allowed: false, reason: 'Token lacks required "manage" scope' };
  }
  if (environment && auth.environment && auth.environment !== '*' && auth.environment !== environment) {
    return { allowed: false, reason: `Token is scoped to environment "${auth.environment}"` };
  }
  return { allowed: true };
}

export function createRateLimiter({ windowMs = 60_000, max = 240 } = {}) {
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
