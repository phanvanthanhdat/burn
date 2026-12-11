import crypto from 'node:crypto';
import net from 'node:net';
import dns from 'node:dns/promises';

export function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a ?? ''), 'utf8');
  const bufB = Buffer.from(String(b ?? ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function hashToken(plaintext) {
  return crypto.createHash('sha256').update(String(plaintext ?? '')).digest('hex');
}

export function generateToken(prefix = 'rs_tok_') {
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
      scopes: ['check', 'meter', 'wallet', 'read', 'export', 'manage', 'admin'],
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

  const scopes = auth.scopes || [];
  const has = (s) => scopes.includes(s);

  if (scope === 'admin' && !has('admin')) {
    return { allowed: false, reason: 'Admin scope required' };
  }
  if (scope === 'manage' && !has('manage')) {
    return { allowed: false, reason: 'Manage scope required' };
  }
  if (scope === 'wallet' && !has('wallet') && !has('manage')) {
    return { allowed: false, reason: 'Wallet scope required' };
  }
  if (scope === 'meter' && !has('meter') && !has('manage')) {
    return { allowed: false, reason: 'Meter scope required' };
  }
  if (scope === 'check' && !has('check') && !has('meter') && !has('manage')) {
    return { allowed: false, reason: 'Check scope required' };
  }
  if (scope === 'export' && !has('export') && !has('manage')) {
    return { allowed: false, reason: 'Export scope required' };
  }
  if (scope === 'read' && !has('read') && !has('manage') && !has('export') && !has('wallet')) {
    return { allowed: false, reason: 'Read scope required' };
  }

  if (tenantId && auth.tenantId && auth.tenantId !== '*' && auth.tenantId !== tenantId) {
    return {
      allowed: false,
      reason: `Token is pinned to tenant "${auth.tenantId}", cannot access "${tenantId}"`
    };
  }

  return { allowed: true };
}

// ---- HMAC-SHA256 Signed Embeddable Customer Usage Portal Tokens ----

export function signPortalToken(
  { tenantId, ttlSec = 3600, allowExport = true, brandingName = '', accentColor = '' },
  signingSecret
) {
  if (!tenantId) throw new Error('tenantId is required for portal token');
  const nowSec = Math.floor(Date.now() / 1000);
  const clampedTtl = Math.max(60, Math.min(86400 * 30, Number(ttlSec) || 3600));
  const payload = {
    v: 1,
    tid: String(tenantId),
    iat: nowSec,
    exp: nowSec + clampedTtl,
    expOk: Boolean(allowExport),
    brand: String(brandingName || '').slice(0, 80),
    accent: /^#[0-9a-fA-F]{6}$/.test(String(accentColor || '')) ? String(accentColor) : ''
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', String(signingSecret)).update(encoded).digest('base64url');
  return {
    token: `rs_portal_${encoded}.${sig}`,
    expiresAt: new Date(payload.exp * 1000).toISOString(),
    payload
  };
}

export function verifyPortalToken(rawToken, signingSecret, nowSec = Math.floor(Date.now() / 1000)) {
  if (typeof rawToken !== 'string' || !rawToken.startsWith('rs_portal_')) {
    return { valid: false, error: 'Malformed portal token' };
  }
  const body = rawToken.slice('rs_portal_'.length);
  const parts = body.split('.');
  if (parts.length !== 2) return { valid: false, error: 'Malformed portal token segments' };
  const [encoded, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', String(signingSecret)).update(encoded).digest('base64url');
  if (!timingSafeEqualStr(sig, expectedSig)) {
    return { valid: false, error: 'Invalid portal token signature' };
  }

  let payload;
  try {
    payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, error: 'Corrupt portal token payload' };
  }

  if (!payload?.tid || typeof payload.exp !== 'number') {
    return { valid: false, error: 'Incomplete portal token claims' };
  }
  if (payload.exp <= nowSec) {
    return { valid: false, error: 'Portal token has expired' };
  }

  return {
    valid: true,
    tenantId: payload.tid,
    allowExport: Boolean(payload.expOk),
    brandingName: payload.brand || '',
    accentColor: payload.accent || '',
    issuedAt: new Date((payload.iat || 0) * 1000).toISOString(),
    expiresAt: new Date(payload.exp * 1000).toISOString()
  };
}

// ---- SSRF Protection ----

export function isPrivateIPv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // AWS/GCP/Azure metadata link-local
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a >= 224) return true; // Multicast / reserved
  return false;
}

export function isPrivateIPv6(ip) {
  const lower = ip.toLowerCase();
  if (lower === '::1' || lower === '::' || lower === '0:0:0:0:0:0:0:1') return true;
  if (lower.startsWith('::ffff:')) {
    const mapped = lower.slice(7);
    if (net.isIPv4(mapped)) return isPrivateIPv4(mapped);
  }
  if (lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) return true;
  if (lower.startsWith('ff')) return true; // Multicast
  return false;
}

export function isPrivateIp(ip) {
  if (!ip) return true;
  const clean = ip.replace(/^\[|\]$/g, '');
  if (net.isIPv4(clean)) return isPrivateIPv4(clean);
  if (net.isIPv6(clean)) return isPrivateIPv6(clean);
  return true;
}

export function validateWebhookUrl(rawUrl, { allowPrivate = false } = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || ''));
  } catch {
    return { valid: false, reason: 'Invalid URL format' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { valid: false, reason: 'Only http: and https: protocols are allowed' };
  }

  if (parsed.username || parsed.password) {
    return { valid: false, reason: 'Embedded credentials in webhook URL are forbidden' };
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return { valid: false, reason: 'Missing hostname' };

  if (!allowPrivate) {
    if (
      host === 'localhost' ||
      host.endsWith('.localhost') ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host === 'metadata.google.internal'
    ) {
      return { valid: false, reason: `SSRF blocked: private or metadata hostname "${host}"` };
    }
    if (net.isIP(host) && isPrivateIp(host)) {
      return { valid: false, reason: `SSRF blocked: private or link-local IP "${host}"` };
    }
  }

  return { valid: true, url: parsed.toString(), hostname: host };
}

export async function assertWebhookUrlSafe(rawUrl, { allowPrivate = false } = {}) {
  const staticCheck = validateWebhookUrl(rawUrl, { allowPrivate });
  if (!staticCheck.valid) return staticCheck;
  if (allowPrivate) return staticCheck;

  const host = staticCheck.hostname;
  if (!net.isIP(host)) {
    try {
      const addresses = await dns.lookup(host, { all: true });
      for (const entry of addresses) {
        if (isPrivateIp(entry.address)) {
          return {
            valid: false,
            reason: `SSRF blocked: DNS resolved "${host}" to private IP "${entry.address}"`
          };
        }
      }
    } catch {
      // Allow DNS failure to fail naturally at fetch time rather than misclassifying
    }
  }
  return staticCheck;
}

// ---- HMAC Webhook Signing ----

export function signWebhookPayload(bodyString, secret, timestampSec = Math.floor(Date.now() / 1000)) {
  const signedContent = `${timestampSec}.${bodyString}`;
  const sig = crypto.createHmac('sha256', String(secret)).update(signedContent).digest('hex');
  return {
    timestamp: String(timestampSec),
    signature: `v1=${sig}`
  };
}

export function verifyWebhookSignature(
  bodyString,
  signatureHeader,
  timestampHeader,
  secrets,
  { toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000) } = {}
) {
  const ts = Number(timestampHeader);
  if (!Number.isFinite(ts)) return { valid: false, reason: 'Invalid timestamp header' };
  if (Math.abs(nowSec - ts) > toleranceSec) {
    return { valid: false, reason: `Timestamp outside replay tolerance (${toleranceSec}s)` };
  }

  const secretList = Array.isArray(secrets) ? secrets.filter(Boolean) : [secrets].filter(Boolean);
  if (secretList.length === 0) return { valid: false, reason: 'No secrets provided' };

  const headerParts = String(signatureHeader || '')
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.startsWith('v1='));

  if (headerParts.length === 0) return { valid: false, reason: 'Missing v1= signature' };

  for (const secret of secretList) {
    const expected = signWebhookPayload(bodyString, secret, ts).signature;
    for (const candidate of headerParts) {
      if (timingSafeEqualStr(candidate, expected)) {
        return { valid: true };
      }
    }
  }

  return { valid: false, reason: 'Signature verification failed' };
}

// ---- XSS & CSV Neutralization ----

export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function sanitizeCsvCell(value) {
  let str = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}
