import crypto from 'node:crypto';
import net from 'node:net';

export function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function hashToken(plaintext) {
  return crypto.createHash('sha256').update(String(plaintext || '')).digest('hex');
}

export function generateToken(prefix = 'al_tok_') {
  return `${prefix}${crypto.randomBytes(24).toString('hex')}`;
}

export function extractApiKey(req, reqUrl = null) {
  const xKey = req.headers['x-api-key'];
  if (typeof xKey === 'string' && xKey.trim()) return xKey.trim();

  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.toLowerCase().startsWith('bearer ')) {
    const token = authHeader.slice(7).trim();
    if (token) return token;
  }

  if (reqUrl) {
    const qKey = reqUrl.searchParams.get('apiKey');
    if (qKey && qKey.trim()) return qKey.trim();
  }
  return '';
}

export function authenticateRequest(req, adminApiKey, store, reqUrl = null) {
  const provided = extractApiKey(req, reqUrl);
  if (!provided) {
    return { authenticated: false, error: 'Missing API key (provide x-api-key or Authorization: Bearer <key>)' };
  }

  if (timingSafeEqualStr(provided, adminApiKey)) {
    return {
      authenticated: true,
      isAdmin: true,
      actor: 'admin:master-key',
      scopes: ['read', 'ingest', 'export', 'manage', 'admin'],
      tenantId: '*',
      tokenId: null
    };
  }

  const tokenHash = hashToken(provided);
  const record = store.findTokenByHash(tokenHash);
  if (!record) {
    return { authenticated: false, error: 'Invalid API key or scoped token' };
  }
  if (record.revokedAt) {
    return { authenticated: false, error: 'API token has been revoked' };
  }
  if (record.expiresAt && new Date(record.expiresAt).getTime() <= Date.now()) {
    return { authenticated: false, error: 'API token has expired' };
  }

  store.touchTokenUsage(record.id);
  return {
    authenticated: true,
    isAdmin: record.scopes.includes('admin'),
    actor: `token:${record.name}`,
    scopes: record.scopes,
    tenantId: record.tenantId || '*',
    tokenId: record.id
  };
}

export function authorizeAccess(auth, { scope = 'read', tenantId = null } = {}) {
  if (!auth?.authenticated) return { allowed: false, reason: 'Not authenticated' };
  if (auth.isAdmin) return { allowed: true };

  if (scope === 'admin' && !auth.scopes.includes('admin')) {
    return { allowed: false, reason: 'Admin scope required' };
  }

  if (scope === 'manage' && !auth.scopes.includes('manage')) {
    return { allowed: false, reason: 'Manage scope required' };
  }

  if (scope === 'ingest' && !auth.scopes.includes('ingest') && !auth.scopes.includes('manage')) {
    return { allowed: false, reason: 'Ingest scope required' };
  }

  if (scope === 'export' && !auth.scopes.includes('export') && !auth.scopes.includes('manage')) {
    return { allowed: false, reason: 'Export scope required' };
  }

  if (scope === 'read' && !auth.scopes.includes('read') && !auth.scopes.includes('manage') && !auth.scopes.includes('export')) {
    return { allowed: false, reason: 'Read scope required' };
  }

  if (tenantId && auth.tenantId && auth.tenantId !== '*' && auth.tenantId !== tenantId) {
    return { allowed: false, reason: `Token is pinned to tenant "${auth.tenantId}", cannot access "${tenantId}"` };
  }

  return { allowed: true };
}

// ---- HMAC-SHA256 Signed Embeddable Customer Portal Tokens ----
export function signPortalToken({ tenantId, ttlSec = 3600, allowExport = true, brandingName = '' }, signingSecret) {
  if (!tenantId) throw new Error('tenantId is required for portal token');
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = {
    v: 1,
    tid: String(tenantId),
    iat: nowSec,
    exp: nowSec + Math.max(60, Math.min(86400 * 30, Number(ttlSec) || 3600)),
    expOk: Boolean(allowExport),
    brand: String(brandingName || '').slice(0, 80)
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', String(signingSecret)).update(encoded).digest('base64url');
  return {
    token: `al_pt_${encoded}.${sig}`,
    expiresAt: new Date(payload.exp * 1000).toISOString(),
    payload
  };
}

export function verifyPortalToken(token, signingSecret) {
  const raw = String(token || '').trim();
  if (!raw.startsWith('al_pt_')) {
    return { valid: false, error: 'Invalid portal token format' };
  }
  const body = raw.slice('al_pt_'.length);
  const parts = body.split('.');
  if (parts.length !== 2) {
    return { valid: false, error: 'Malformed portal token segments' };
  }
  const [encoded, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', String(signingSecret)).update(encoded).digest('base64url');
  if (!timingSafeEqualStr(sig, expectedSig)) {
    return { valid: false, error: 'Portal token signature mismatch' };
  }
  let payload;
  try {
    payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, error: 'Corrupted portal token payload' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (!payload?.tid || typeof payload.exp !== 'number' || nowSec > payload.exp) {
    return { valid: false, error: 'Portal session token has expired' };
  }
  return {
    valid: true,
    tenantId: payload.tid,
    allowExport: Boolean(payload.expOk),
    brandingName: payload.brand || '',
    expiresAt: new Date(payload.exp * 1000).toISOString()
  };
}

// ---- SSRF Guard ----
function isPrivateIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // Cloud metadata IMDS
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a >= 224) return true;
  return false;
}

function isPrivateIpv6(ip) {
  const lower = ip.toLowerCase().replace(/^\[|\]$/g, '');
  if (lower === '::1' || lower === '::') return true;
  if (lower.startsWith('fc') || lower.startsWith('fd')) return true;
  if (lower.startsWith('fe80:')) return true;
  if (lower.startsWith('::ffff:')) {
    const mapped = lower.slice('::ffff:'.length);
    if (net.isIPv4(mapped)) return isPrivateIpv4(mapped);
  }
  return false;
}

export function validateWebhookUrl(rawUrl, { allowPrivate = false } = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    return { ok: false, reason: 'Invalid URL format' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, reason: 'Only http:// and https:// schemes are permitted' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: 'Embedded URL credentials are not permitted' };
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname) return { ok: false, reason: 'Missing hostname' };

  const blockedHosts = new Set([
    'localhost',
    'localhost.localdomain',
    'metadata.google.internal',
    'metadata.goog',
    'instance-data',
    '169.254.169.254',
    '100.100.100.200'
  ]);

  if (!allowPrivate) {
    if (blockedHosts.has(hostname) || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
      return { ok: false, reason: `Blocked internal/metadata host "${hostname}"` };
    }
    const bare = hostname.replace(/^\[|\]$/g, '');
    const ipType = net.isIP(bare);
    if (ipType === 4 && isPrivateIpv4(bare)) {
      return { ok: false, reason: `Blocked private/loopback IPv4 address "${bare}"` };
    }
    if (ipType === 6 && isPrivateIpv6(bare)) {
      return { ok: false, reason: `Blocked private/loopback IPv6 address "${bare}"` };
    }
  }

  return { ok: true, url: parsed.toString() };
}

export function createRateLimiter({ windowMs = 60_000, max = 600 } = {}) {
  const buckets = new Map();
  return function check(key) {
    const now = Date.now();
    let entry = buckets.get(key);
    if (!entry || now - entry.windowStart >= windowMs) {
      entry = { windowStart: now, count: 0 };
      buckets.set(key, entry);
    }
    entry.count += 1;
    if (entry.count > max) {
      return {
        allowed: false,
        retryAfterSec: Math.max(1, Math.ceil((entry.windowStart + windowMs - now) / 1000))
      };
    }
    return { allowed: true, remaining: max - entry.count };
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

export function csvSafeCell(val) {
  let s = String(val ?? '');
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}
