import net from 'node:net';
import { sha256Hex, timingSafeEqualStr } from './crypto-engine.js';

/**
 * SSRF Protection for outbound webhook URLs.
 * Blocks cloud metadata endpoints, RFC1918 private networks, loopback, and link-local hosts
 * unless allowPrivateWebhooks is explicitly enabled (used in local test harness).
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
  if (a === 10) return true;                          // 10.0.0.0/8
  if (a === 127) return true;                         // 127.0.0.0/8 loopback
  if (a === 0) return true;                           // 0.0.0.0/8
  if (a === 169 && b === 254) return true;            // 169.254.0.0/16 AWS/GCP/Azure metadata
  if (a === 172 && b >= 16 && b <= 31) return true;   // 172.16.0.0/12
  if (a === 192 && b === 168) return true;            // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true;  // 100.64.0.0/10 CGNAT
  return false;
}

function isPrivateIPv6(ip) {
  const lower = ip.toLowerCase();
  if (lower === '::1' || lower === '::') return true;
  if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // ULA fc00::/7
  if (lower.startsWith('fe8') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) return true; // Link-local fe80::/10
  if (lower.startsWith('::ffff:')) {
    const v4 = lower.slice(7);
    if (net.isIP(v4) === 4) return isPrivateIPv4(v4);
  }
  return false;
}

/**
 * Extracts auth credential from x-api-key or Authorization: Bearer header.
 */
export function extractCredential(req) {
  const xKey = req.headers['x-api-key'];
  if (typeof xKey === 'string' && xKey.trim()) return xKey.trim();
  const auth = req.headers.authorization;
  if (typeof auth === 'string' && auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  return '';
}

/**
 * Authenticates either the master Admin API Key or a Scoped Service Token (`evg_live_...`).
 */
export function authenticateRequest(req, adminApiKey, store) {
  const cred = extractCredential(req);
  if (!cred) {
    return { authenticated: false, error: 'Missing API key or service token' };
  }

  if (timingSafeEqualStr(cred, adminApiKey)) {
    return {
      authenticated: true,
      role: 'admin',
      actor: 'admin',
      tokenRecord: null
    };
  }

  if (cred.startsWith('evg_live_')) {
    const hash = sha256Hex(cred);
    const tokenRecord = store.findTokenByHash(hash);
    if (!tokenRecord) {
      return { authenticated: false, error: 'Invalid service token' };
    }
    if (tokenRecord.revokedAt) {
      return { authenticated: false, error: 'Service token has been revoked' };
    }
    if (tokenRecord.expiresAt && new Date(tokenRecord.expiresAt).getTime() <= Date.now()) {
      return { authenticated: false, error: 'Service token has expired' };
    }
    store.recordTokenUsage(tokenRecord.id);
    return {
      authenticated: true,
      role: 'service_token',
      actor: `token:${tokenRecord.name}`,
      tokenRecord
    };
  }

  return { authenticated: false, error: 'Unauthorized credential' };
}

/**
 * Checks whether an authenticated principal has permission on a project/env.
 */
export function authorizeScope(auth, { projectId = null, env = null, permission = 'read' } = {}) {
  if (!auth || !auth.authenticated) return { allowed: false, reason: 'Unauthenticated' };
  if (auth.role === 'admin') return { allowed: true };

  const tok = auth.tokenRecord;
  if (!tok) return { allowed: false, reason: 'Invalid token principal' };

  if (permission === 'admin') {
    return { allowed: false, reason: 'Admin privileges required' };
  }
  if (!Array.isArray(tok.permissions) || !tok.permissions.includes(permission)) {
    return { allowed: false, reason: `Token lacks "${permission}" permission` };
  }
  if (projectId && tok.projectId && tok.projectId !== '*' && tok.projectId !== projectId) {
    return { allowed: false, reason: `Token is scoped to project "${tok.projectId}"` };
  }
  if (env && Array.isArray(tok.environments) && !tok.environments.includes('*') && !tok.environments.includes(env)) {
    return { allowed: false, reason: `Token is not authorized for environment "${env}"` };
  }
  return { allowed: true };
}

/**
 * Sliding-window in-memory rate limiter for brute-force protection on public endpoints.
 */
export function createRateLimiter({ windowMs = 60_000, max = 30 } = {}) {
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
