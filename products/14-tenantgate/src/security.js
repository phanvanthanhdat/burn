import crypto from 'node:crypto';
import net from 'node:net';

export const TOKEN_SCOPES = [
  'tenants:read',
  'tenants:write',
  'sso:read',
  'sso:write',
  'scim:sync',
  'policy:read',
  'policy:write',
  'policy:check',
  'impersonation:request',
  'impersonation:approve',
  'impersonation:read',
  'webhooks:write',
  'audit:read',
  'admin'
];

export function randomId(prefix = 'id') {
  return `${prefix}_${crypto.randomBytes(9).toString('hex')}`;
}

export function randomToken(prefix = 'tg', bytes = 24) {
  return `${prefix}_${crypto.randomBytes(bytes).toString('hex')}`;
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input)).digest('hex');
}

export function hmacSha256Hex(secret, payload) {
  return crypto.createHmac('sha256', String(secret)).update(String(payload)).digest('hex');
}

export function base64UrlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlDecode(str) {
  const normalized = String(str).replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (normalized.length % 4)) % 4;
  return Buffer.from(normalized + '='.repeat(padLen), 'base64');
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

// --- AES-256-GCM Secret Envelope Encryption ---

export function deriveMasterKey(secretMaterial) {
  return crypto.createHash('sha256').update(String(secretMaterial)).digest();
}

export function encryptSecret(plaintext, masterKeyBuffer, aad = 'tenantgate:secret') {
  if (plaintext === null || plaintext === undefined || plaintext === '') return null;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', masterKeyBuffer, iv);
  cipher.setAAD(Buffer.from(String(aad), 'utf8'));
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    alg: 'AES-256-GCM',
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ciphertext: encrypted.toString('base64')
  };
}

export function decryptSecret(envelope, masterKeyBuffer, aad = 'tenantgate:secret') {
  if (!envelope || !envelope.ciphertext) return null;
  const iv = Buffer.from(envelope.iv, 'base64');
  const tag = Buffer.from(envelope.tag, 'base64');
  const ciphertext = Buffer.from(envelope.ciphertext, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', masterKeyBuffer, iv);
  decipher.setAAD(Buffer.from(String(aad), 'utf8'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
}

// --- Asymmetric Signing Keys & Native JWT (EdDSA / RS256 / HS256) ---

export function generateEd25519KeyPair(kid = randomId('kid_ed')) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicJwk = publicKey.export({ format: 'jwk' });
  return {
    kid,
    alg: 'EdDSA',
    kty: 'OKP',
    use: 'sig',
    createdAt: new Date().toISOString(),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicJwk: { ...publicJwk, kid, alg: 'EdDSA', use: 'sig' }
  };
}

export function generateRsaKeyPair(kid = randomId('kid_rsa')) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicExponent: 0x10001
  });
  const publicJwk = publicKey.export({ format: 'jwk' });
  return {
    kid,
    alg: 'RS256',
    kty: 'RSA',
    use: 'sig',
    createdAt: new Date().toISOString(),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicJwk: { ...publicJwk, kid, alg: 'RS256', use: 'sig' }
  };
}

export function signJwt(payload, signingKey, options = {}) {
  const nowSec = Math.floor((options.nowMs ?? Date.now()) / 1000);
  const alg = options.alg || signingKey.alg || 'EdDSA';
  const header = {
    typ: options.typ || 'JWT',
    alg,
    ...(signingKey.kid ? { kid: signingKey.kid } : {})
  };
  const body = {
    iat: nowSec,
    ...(options.expiresInSec ? { exp: nowSec + options.expiresInSec } : {}),
    ...(options.issuer ? { iss: options.issuer } : {}),
    ...(options.audience ? { aud: options.audience } : {}),
    ...payload
  };
  const encodedHeader = base64UrlEncode(JSON.stringify(header));
  const encodedBody = base64UrlEncode(JSON.stringify(body));
  const signingInput = `${encodedHeader}.${encodedBody}`;

  let sig;
  if (alg === 'EdDSA') {
    const keyObj = crypto.createPrivateKey(signingKey.privateKeyPem);
    sig = crypto.sign(null, Buffer.from(signingInput, 'utf8'), keyObj);
  } else if (alg === 'RS256') {
    const keyObj = crypto.createPrivateKey(signingKey.privateKeyPem);
    sig = crypto.sign('sha256', Buffer.from(signingInput, 'utf8'), keyObj);
  } else if (alg === 'HS256') {
    const secret = typeof signingKey === 'string' ? signingKey : signingKey.secret;
    sig = crypto.createHmac('sha256', String(secret)).update(signingInput).digest();
  } else {
    throw new Error(`Unsupported JWT signing algorithm: ${alg}`);
  }
  return `${signingInput}.${base64UrlEncode(sig)}`;
}

export function verifyJwt(token, keyResolver, options = {}) {
  if (typeof token !== 'string') {
    return { valid: false, error: 'JWT_INVALID_FORMAT', message: 'Token must be a string' };
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    return { valid: false, error: 'JWT_INVALID_FORMAT', message: 'JWT must have 3 dot-separated parts' };
  }
  let header;
  let payload;
  try {
    header = JSON.parse(base64UrlDecode(parts[0]).toString('utf8'));
    payload = JSON.parse(base64UrlDecode(parts[1]).toString('utf8'));
  } catch {
    return { valid: false, error: 'JWT_DECODE_FAILED', message: 'Failed to decode JWT header or payload' };
  }

  const alg = header.alg;
  if (!alg || alg === 'none') {
    return { valid: false, error: 'JWT_UNSUPPORTED_ALG', message: 'Algorithm "none" or missing alg is rejected' };
  }
  if (options.allowedAlgs && !options.allowedAlgs.includes(alg)) {
    return { valid: false, error: 'JWT_UNSUPPORTED_ALG', message: `Algorithm ${alg} is not allowed` };
  }

  const keyInfo = typeof keyResolver === 'function' ? keyResolver(header, payload) : keyResolver;
  if (!keyInfo) {
    return { valid: false, error: 'JWT_UNKNOWN_KID', message: `No verification key found for kid=${header.kid ?? 'none'}` };
  }

  const signingInput = `${parts[0]}.${parts[1]}`;
  const signatureBuf = base64UrlDecode(parts[2]);

  let verified = false;
  try {
    if (alg === 'EdDSA') {
      const pubKey = keyInfo.publicKeyPem
        ? crypto.createPublicKey(keyInfo.publicKeyPem)
        : crypto.createPublicKey({ key: keyInfo, format: 'jwk' });
      verified = crypto.verify(null, Buffer.from(signingInput, 'utf8'), pubKey, signatureBuf);
    } else if (alg === 'RS256') {
      const pubKey = keyInfo.publicKeyPem
        ? crypto.createPublicKey(keyInfo.publicKeyPem)
        : crypto.createPublicKey({ key: keyInfo, format: 'jwk' });
      verified = crypto.verify('sha256', Buffer.from(signingInput, 'utf8'), pubKey, signatureBuf);
    } else if (alg === 'HS256') {
      const secret = typeof keyInfo === 'string' ? keyInfo : keyInfo.secret;
      const expected = crypto.createHmac('sha256', String(secret)).update(signingInput).digest();
      verified = expected.length === signatureBuf.length && crypto.timingSafeEqual(expected, signatureBuf);
    } else {
      return { valid: false, error: 'JWT_UNSUPPORTED_ALG', message: `Unsupported algorithm ${alg}` };
    }
  } catch (err) {
    return { valid: false, error: 'JWT_VERIFY_ERROR', message: err.message };
  }

  if (!verified) {
    return { valid: false, error: 'JWT_INVALID_SIGNATURE', message: 'Cryptographic signature verification failed' };
  }

  const nowSec = Math.floor((options.nowMs ?? Date.now()) / 1000);
  const skew = options.clockSkewSec ?? 30;
  if (typeof payload.exp === 'number' && nowSec > payload.exp + skew) {
    return { valid: false, error: 'JWT_EXPIRED', message: 'JWT has expired' };
  }
  if (typeof payload.nbf === 'number' && nowSec < payload.nbf - skew) {
    return { valid: false, error: 'JWT_NOT_YET_VALID', message: 'JWT is not yet valid (nbf)' };
  }
  if (options.issuer && payload.iss !== options.issuer) {
    return { valid: false, error: 'JWT_ISSUER_MISMATCH', message: `Expected iss=${options.issuer}, got ${payload.iss}` };
  }
  if (options.audience) {
    const audList = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!audList.includes(options.audience)) {
      return { valid: false, error: 'JWT_AUDIENCE_MISMATCH', message: `Audience ${options.audience} not present` };
    }
  }
  if (options.nonce && payload.nonce !== options.nonce) {
    return { valid: false, error: 'JWT_NONCE_MISMATCH', message: 'OIDC nonce mismatch' };
  }

  return { valid: true, header, payload };
}

// --- Tamper-Evident SHA-256 Audit Chain ---

export function computeAuditHash(entry, prevHash = 'GENESIS') {
  const material = {
    seq: entry.seq,
    id: entry.id,
    ts: entry.ts,
    tenantId: entry.tenantId ?? null,
    category: entry.category ?? 'system',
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

// --- SSRF Protection ---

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
  if (a >= 224) return true;
  return false;
}

function isPrivateIpv6(ip) {
  const normalized = ip.toLowerCase();
  if (normalized === '::1' || normalized === '::') return true;
  if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true;
  if (normalized.startsWith('fe8') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) {
    return true;
  }
  if (normalized.startsWith('::ffff:')) {
    const v4 = normalized.slice(7);
    if (net.isIPv4(v4)) return isPrivateIpv4(v4);
    const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(v4);
    if (hexMatch) {
      const hi = Number.parseInt(hexMatch[1], 16);
      const lo = Number.parseInt(hexMatch[2], 16);
      const mapped = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
      return isPrivateIpv4(mapped);
    }
  }
  return false;
}

export function validateOutboundUrl(rawUrl, options = {}) {
  const allowLocalhost = Boolean(options.allowLocalhost);
  let parsed;
  try {
    parsed = new URL(String(rawUrl));
  } catch {
    return { valid: false, reason: 'Invalid URL syntax' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { valid: false, reason: `Unsupported protocol: ${parsed.protocol}` };
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!host) {
    return { valid: false, reason: 'Missing hostname' };
  }
  if (host === 'metadata.google.internal' || host === 'metadata' || host.endsWith('.internal')) {
    return { valid: false, reason: `Blocked internal metadata host: ${host}` };
  }
  const isLocalName = host === 'localhost' || host.endsWith('.localhost') || host === '127.0.0.1' || host === '::1';
  if (isLocalName) {
    if (allowLocalhost) return { valid: true, url: parsed.toString() };
    return { valid: false, reason: `Blocked loopback host: ${host}` };
  }
  const ipVersion = net.isIP(host);
  if (ipVersion === 4 && isPrivateIpv4(host)) {
    return { valid: false, reason: `Blocked private IPv4 address: ${host}` };
  }
  if (ipVersion === 6 && isPrivateIpv6(host)) {
    return { valid: false, reason: `Blocked private IPv6 address: ${host}` };
  }
  return { valid: true, url: parsed.toString() };
}

// --- Portal Magic Link (Zero-Leakage Tenant IT Admin Self-Serve Portal) ---

export function signPortalToken(payload, secret, ttlSec = 3600, nowMs = Date.now()) {
  const exp = Math.floor(nowMs / 1000) + ttlSec;
  const body = {
    tid: payload.tenantId,
    role: payload.role || 'it_admin',
    email: payload.email || null,
    jti: payload.jti || randomId('ptk'),
    exp
  };
  const encoded = base64UrlEncode(JSON.stringify(body));
  const sig = hmacSha256Hex(secret, `portal:${encoded}`);
  return `${encoded}.${sig}`;
}

export function verifyPortalToken(token, secret, nowMs = Date.now()) {
  if (typeof token !== 'string' || !token.includes('.')) {
    return { valid: false, reason: 'Malformed portal token' };
  }
  const [encoded, sig] = token.split('.');
  const expected = hmacSha256Hex(secret, `portal:${encoded}`);
  if (!safeEqual(sig, expected)) {
    return { valid: false, reason: 'Invalid portal token signature' };
  }
  let body;
  try {
    body = JSON.parse(base64UrlDecode(encoded).toString('utf8'));
  } catch {
    return { valid: false, reason: 'Corrupted portal token payload' };
  }
  const nowSec = Math.floor(nowMs / 1000);
  if (!body.tid || !body.exp || nowSec > body.exp) {
    return { valid: false, reason: 'Portal token expired' };
  }
  return { valid: true, claims: body };
}

// --- Safe Escapers ---

export function escapeHtml(input) {
  return String(input ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function escapeXml(input) {
  return escapeHtml(input).replace(/&#39;/g, '&apos;');
}

export function csvCell(input) {
  let str = String(input ?? '');
  const trimmed = str.trimStart();
  if (trimmed.length > 0 && ['=', '+', '-', '@', '\t', '\r'].includes(trimmed[0])) {
    str = `'${str}`;
  }
  return `"${str.replace(/"/g, '""')}"`;
}

// --- IP CIDR Matching (for ABAC Policy Conditions) ---

function ipv4ToInt(ip) {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

export function ipMatchesCidr(ip, cidr) {
  if (!ip || !cidr) return false;
  const cleanIp = String(ip).replace(/^::ffff:/, '');
  if (!cidr.includes('/')) return cleanIp === cidr;
  const [network, prefixStr] = cidr.split('/');
  const prefix = Number.parseInt(prefixStr, 10);
  if (Number.isNaN(prefix) || prefix < 0 || prefix > 32) return false;
  const ipInt = ipv4ToInt(cleanIp);
  const netInt = ipv4ToInt(network);
  if (ipInt === null || netInt === null) return false;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ipInt & mask) === (netInt & mask);
}
