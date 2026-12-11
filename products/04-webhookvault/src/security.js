import crypto from 'node:crypto';
import net from 'node:net';

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data'
]);

function ipv4ToInt(ip) {
  const parts = ip.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function inCidrV4(ipInt, baseStr, prefixLen) {
  const base = ipv4ToInt(baseStr);
  if (base === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipInt & mask) === (base & mask);
}

export function isPrivateOrReservedIp(host) {
  const cleaned = String(host || '').replace(/^\[|\]$/g, '').toLowerCase();
  const ipVersion = net.isIP(cleaned);

  if (ipVersion === 4) {
    const n = ipv4ToInt(cleaned);
    if (n === null) return true;
    return (
      inCidrV4(n, '0.0.0.0', 8) ||       // "This network"
      inCidrV4(n, '10.0.0.0', 8) ||      // RFC1918
      inCidrV4(n, '100.64.0.0', 10) ||   // CGNAT
      inCidrV4(n, '127.0.0.0', 8) ||     // Loopback
      inCidrV4(n, '169.254.0.0', 16) ||  // Link-local / Cloud Metadata (AWS/GCP/Azure)
      inCidrV4(n, '172.16.0.0', 12) ||   // RFC1918
      inCidrV4(n, '192.168.0.0', 16) ||  // RFC1918
      inCidrV4(n, '224.0.0.0', 4) ||     // Multicast
      inCidrV4(n, '240.0.0.0', 4)        // Reserved
    );
  }

  if (ipVersion === 6) {
    if (cleaned === '::1' || cleaned === '::') return true;
    if (cleaned.startsWith('fc') || cleaned.startsWith('fd')) return true; // Unique local
    if (cleaned.startsWith('fe8') || cleaned.startsWith('fe9') || cleaned.startsWith('fea') || cleaned.startsWith('feb')) {
      return true; // Link-local
    }
    if (cleaned.startsWith('::ffff:')) {
      const mappedV4 = cleaned.slice(7);
      if (net.isIP(mappedV4) === 4) return isPrivateOrReservedIp(mappedV4);
    }
    return false;
  }

  return false;
}

/**
 * Validate a webhook target URL against SSRF risks.
 * Blocks non-HTTP(S), cloud metadata IPs, and private/loopback targets unless `allowPrivateTargets: true`.
 */
export function validateTargetUrl(urlStr, { allowPrivateTargets = false } = {}) {
  if (typeof urlStr !== 'string' || urlStr.trim().length === 0) {
    return { valid: false, code: 'INVALID_URL', reason: 'Endpoint URL is required' };
  }

  let parsed;
  try {
    parsed = new URL(urlStr.trim());
  } catch {
    return { valid: false, code: 'INVALID_URL', reason: 'Malformed URL syntax' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      valid: false,
      code: 'DISALLOWED_PROTOCOL',
      reason: `Protocol "${parsed.protocol}" is not permitted; use https:// or http://`
    };
  }

  const host = parsed.hostname.toLowerCase();

  // Always block cloud metadata hosts even if private targets are allowed
  if (
    host === '169.254.169.254' ||
    host === '169.254.170.2' ||
    host === 'metadata.google.internal' ||
    host === 'metadata.goog' ||
    host === 'fd00:ec2::254' ||
    host === '[fd00:ec2::254]'
  ) {
    return {
      valid: false,
      code: 'SSRF_METADATA_BLOCKED',
      reason: 'Cloud instance metadata endpoints are strictly blocked'
    };
  }

  if (!allowPrivateTargets) {
    if (BLOCKED_HOSTNAMES.has(host) || host.endsWith('.localhost') || host.endsWith('.internal') || host.endsWith('.local')) {
      return {
        valid: false,
        code: 'SSRF_PRIVATE_HOST_BLOCKED',
        reason: `Private/local hostname "${host}" is blocked by SSRF policy`
      };
    }

    if (isPrivateOrReservedIp(host)) {
      return {
        valid: false,
        code: 'SSRF_PRIVATE_IP_BLOCKED',
        reason: `Private or reserved IP "${host}" is blocked by SSRF policy`
      };
    }
  }

  return { valid: true, normalizedUrl: parsed.toString() };
}

/**
 * Timing-safe string comparison for API keys.
 */
export function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Extract bearer or `x-api-key` token from incoming HTTP request headers.
 */
export function extractApiKey(headers) {
  if (!headers || typeof headers !== 'object') return null;
  const direct = headers['x-api-key'];
  if (typeof direct === 'string' && direct.trim()) return direct.trim();

  const auth = headers.authorization;
  if (typeof auth === 'string') {
    const match = auth.match(/^Bearer\s+(.+)$/i);
    if (match && match[1]) return match[1].trim();
  }
  return null;
}

/**
 * Sanitize user-supplied custom headers to prevent overriding critical transport/signature headers.
 */
const FORBIDDEN_CUSTOM_HEADERS = new Set([
  'host',
  'content-length',
  'transfer-encoding',
  'connection',
  'webhook-id',
  'webhook-timestamp',
  'webhook-signature'
]);

export function sanitizeCustomHeaders(customHeaders) {
  if (!customHeaders || typeof customHeaders !== 'object' || Array.isArray(customHeaders)) {
    return {};
  }
  const clean = {};
  for (const [key, val] of Object.entries(customHeaders)) {
    const trimmedKey = String(key).trim();
    if (!trimmedKey || !/^[A-Za-z0-9-]+$/.test(trimmedKey)) continue;
    if (FORBIDDEN_CUSTOM_HEADERS.has(trimmedKey.toLowerCase())) continue;
    const strVal = String(val ?? '').replace(/[\r\n]+/g, ' ').slice(0, 512);
    clean[trimmedKey] = strVal;
  }
  return clean;
}
