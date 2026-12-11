import crypto from 'node:crypto';
import net from 'node:net';

const CLOUD_METADATA_HOSTS = new Set([
  '169.254.169.254',
  '169.254.170.2',
  '100.100.100.200',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'fd00:ec2::254'
]);

const FORBIDDEN_REQUEST_HEADERS = new Set([
  'host',
  'content-length',
  'connection',
  'transfer-encoding',
  'upgrade',
  'proxy-authorization',
  'cookie'
]);

export function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    // Burn equal time before returning false
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

export function extractApiKey(headers = {}) {
  const direct = headers['x-api-key'];
  if (typeof direct === 'string' && direct.trim()) return direct.trim();
  const auth = headers['authorization'];
  if (typeof auth === 'string' && auth.toLowerCase().startsWith('bearer ')) {
    const token = auth.slice(7).trim();
    if (token) return token;
  }
  return null;
}

function isPrivateIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 127) return true; // Loopback
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 169 && b === 254) return true; // Link-local / Cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  return false;
}

function isPrivateIpv6(ip) {
  const lower = ip.toLowerCase().replace(/^\[|\]$/g, '');
  if (lower === '::1' || lower === '::') return true;
  if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // Unique local
  if (lower.startsWith('fe80')) return true; // Link-local
  if (lower.startsWith('::ffff:')) {
    const mapped = lower.slice(7);
    if (net.isIPv4(mapped)) return isPrivateIpv4(mapped);
  }
  return false;
}

export function validateTargetUrl(rawUrl, { allowPrivateTargets = false } = {}) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw Object.assign(new Error('Target URL is required'), { statusCode: 400, code: 'INVALID_URL' });
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw Object.assign(new Error('Malformed target URL'), { statusCode: 400, code: 'INVALID_URL' });
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw Object.assign(new Error(`Unsupported protocol "${parsed.protocol}". Only http: and https: are allowed.`), {
      statusCode: 400,
      code: 'UNSAFE_PROTOCOL'
    });
  }
  if (parsed.username || parsed.password) {
    throw Object.assign(new Error('Embedded credentials in target URL are forbidden'), {
      statusCode: 400,
      code: 'UNSAFE_URL_CREDENTIALS'
    });
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (CLOUD_METADATA_HOSTS.has(host)) {
    throw Object.assign(new Error(`Blocked SSRF cloud metadata target: ${host}`), {
      statusCode: 400,
      code: 'SSRF_BLOCKED'
    });
  }

  if (!allowPrivateTargets) {
    if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) {
      throw Object.assign(new Error(`Blocked private/internal hostname: ${host}`), {
        statusCode: 400,
        code: 'SSRF_BLOCKED'
      });
    }
    if (net.isIPv4(host) && isPrivateIpv4(host)) {
      throw Object.assign(new Error(`Blocked private IPv4 target: ${host}`), {
        statusCode: 400,
        code: 'SSRF_BLOCKED'
      });
    }
    if (net.isIPv6(host) && isPrivateIpv6(host)) {
      throw Object.assign(new Error(`Blocked private IPv6 target: ${host}`), {
        statusCode: 400,
        code: 'SSRF_BLOCKED'
      });
    }
  }

  return parsed.toString();
}

export function sanitizeCustomHeaders(headers) {
  if (!headers || typeof headers !== 'object' || Array.isArray(headers)) return {};
  const clean = {};
  for (const [k, v] of Object.entries(headers)) {
    const key = String(k).trim();
    if (!key || FORBIDDEN_REQUEST_HEADERS.has(key.toLowerCase())) continue;
    if (/[\r\n]/.test(key) || /[\r\n]/.test(String(v))) continue;
    clean[key] = String(v).slice(0, 512);
  }
  return clean;
}

export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function sanitizeCsvCell(val) {
  const s = String(val ?? '');
  const trimmed = s.replace(/\r?\n/g, ' ');
  const formulaSafe = /^[=+\-@\t\r]/.test(trimmed) ? `'${trimmed}` : trimmed;
  if (/[",]/.test(formulaSafe)) {
    return `"${formulaSafe.replace(/"/g, '""')}"`;
  }
  return formulaSafe;
}

export function slugify(input) {
  return String(input || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
}

export function sanitizeHexColor(color, fallback = '#2563eb') {
  if (typeof color !== 'string') return fallback;
  const trimmed = color.trim();
  return /^#[0-9a-fA-F]{6}$/.test(trimmed) ? trimmed : fallback;
}
