'use strict';

const crypto = require('node:crypto');
const net = require('node:net');

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const ROLE_PERMISSIONS = {
  ADMIN: new Set(['*']),
  QA_VALIDATION_LEAD: new Set([
    'overview:read',
    'systems:read',
    'systems:write',
    'vsr:certify',
    'controls:read',
    'controls:write',
    'protocols:read',
    'protocols:write',
    'protocols:approve',
    'capas:read',
    'capas:write',
    'capas:close',
    'changes:read',
    'changes:write',
    'changes:approve',
    'reviews:read',
    'reviews:write',
    'reviews:certify',
    'suppliers:read',
    'suppliers:write',
    'suppliers:certify',
    'waivers:read',
    'waivers:write',
    'waivers:approve',
    'governance:freeze',
    'radar:run',
    'vault:read',
    'vault:write',
    'vault:decrypt',
    'vault:rotate',
    'vault:hold',
    'vault:shred',
    'portal:admin',
    'webhooks:read',
    'webhooks:write',
    'exports:read',
    'audit:read',
    'keys:rotate',
  ]),
  SYSTEM_OWNER_CSV: new Set([
    'overview:read',
    'systems:read',
    'systems:write',
    'vsr:certify',
    'controls:read',
    'controls:write',
    'protocols:read',
    'protocols:write',
    'protocols:approve',
    'capas:read',
    'capas:write',
    'capas:close',
    'changes:read',
    'changes:write',
    'changes:approve',
    'reviews:read',
    'reviews:write',
    'reviews:certify',
    'suppliers:read',
    'suppliers:write',
    'suppliers:certify',
    'waivers:read',
    'waivers:write',
    'waivers:approve',
    'governance:freeze',
    'radar:run',
    'vault:read',
    'vault:decrypt',
    'portal:admin',
    'exports:read',
    'audit:read',
  ]),
  VALIDATION_ENGINEER: new Set([
    'overview:read',
    'systems:read',
    'systems:write',
    'controls:read',
    'controls:write',
    'protocols:read',
    'protocols:write',
    'capas:read',
    'capas:write',
    'changes:read',
    'changes:write',
    'reviews:read',
    'reviews:write',
    'suppliers:read',
    'suppliers:write',
    'waivers:read',
    'waivers:write',
    'vault:read',
    'vault:write',
    'exports:read',
    'audit:read',
  ]),
  SITE_QA_LIAISON: new Set([
    'overview:read',
    'systems:read',
    'systems:write',
    'controls:read',
    'controls:write',
    'protocols:read',
    'protocols:write',
    'capas:read',
    'capas:write',
    'changes:read',
    'changes:write',
    'reviews:read',
    'reviews:write',
    'suppliers:read',
    'suppliers:write',
    'waivers:read',
    'vault:read',
    'vault:write',
    'exports:read',
    'audit:read',
  ]),
  AUDITOR: new Set([
    'overview:read',
    'systems:read',
    'controls:read',
    'protocols:read',
    'capas:read',
    'changes:read',
    'reviews:read',
    'suppliers:read',
    'waivers:read',
    'vault:read',
    'exports:read',
    'audit:read',
  ]),
};

function assertNoPrototypePollution(obj, seen = new Set()) {
  if (!obj || typeof obj !== 'object') return;
  if (seen.has(obj)) return;
  seen.add(obj);
  if (Array.isArray(obj)) {
    for (const item of obj) assertNoPrototypePollution(item, seen);
    return;
  }
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_KEYS.has(key)) {
      const err = new Error(`Forbidden key "${key}" rejected`);
      err.status = 400;
      err.code = 'PROTOTYPE_POLLUTION_BLOCKED';
      throw err;
    }
    assertNoPrototypePollution(obj[key], seen);
  }
}

function hasPermission(role, permission) {
  const perms = ROLE_PERMISSIONS[role];
  if (!perms) return false;
  return perms.has('*') || perms.has(permission);
}

function canAccessSiteScope(actor, siteCode) {
  if (!actor || !actor.siteScope || actor.siteScope === 'ALL') return true;
  if (!siteCode || siteCode === 'ALL') return true;
  return String(siteCode).toUpperCase() === String(actor.siteScope).toUpperCase();
}

function securityHeaders() {
  return {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'geolocation=(), microphone=(), camera=()',
    'Content-Security-Policy':
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
  };
}

function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalStringify(v)).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(',')}}`;
}

function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input)).digest('hex');
}

function generateId(prefix) {
  return `${prefix}_${crypto.randomBytes(8).toString('hex')}`;
}

function base64UrlEncode(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlDecode(str) {
  const normalized = String(str).replace(/-/g, '+').replace(/_/g, '/');
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  return Buffer.from(normalized + pad, 'base64');
}

function createEd25519KeyRecord(kid) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicJwk = publicKey.export({ format: 'jwk' });
  const privatePem = privateKey.export({ format: 'pem', type: 'pkcs8' });
  const publicPem = publicKey.export({ format: 'pem', type: 'spki' });
  return {
    kid,
    kty: 'OKP',
    crv: 'Ed25519',
    alg: 'EdDSA',
    use: 'sig',
    x: publicJwk.x,
    publicPem,
    privatePem,
    createdAt: new Date().toISOString(),
    status: 'ACTIVE',
  };
}

function ensureSigningKeys(state) {
  if (!state.security) state.security = {};
  if (!Array.isArray(state.security.signingKeys) || state.security.signingKeys.length === 0) {
    const first = createEd25519KeyRecord(`gxp-ed25519-${Date.now()}-1`);
    state.security.signingKeys = [first];
    state.security.activeKid = first.kid;
  }
  if (!state.security.portalSecret) {
    state.security.portalSecret = crypto.randomBytes(32).toString('hex');
  }
  if (!Array.isArray(state.security.revokedPortalJtis)) {
    state.security.revokedPortalJtis = [];
  }
  return state.security;
}

function getActiveSigningKey(state) {
  const sec = ensureSigningKeys(state);
  return sec.signingKeys.find((k) => k.kid === sec.activeKid) || sec.signingKeys[0];
}

function rotateSigningKeys(state) {
  const sec = ensureSigningKeys(state);
  const nextNum = sec.signingKeys.length + 1;
  const fresh = createEd25519KeyRecord(`gxp-ed25519-${Date.now()}-${nextNum}`);
  for (const k of sec.signingKeys) {
    k.status = 'VERIFY_ONLY';
  }
  sec.signingKeys.push(fresh);
  if (sec.signingKeys.length > 4) {
    sec.signingKeys = sec.signingKeys.slice(-4);
  }
  sec.activeKid = fresh.kid;
  return {
    activeKid: fresh.kid,
    totalKeys: sec.signingKeys.length,
    jwks: getJwks(state),
  };
}

function getJwks(state) {
  const sec = ensureSigningKeys(state);
  return {
    keys: sec.signingKeys.map((k) => ({
      kid: k.kid,
      kty: k.kty,
      crv: k.crv,
      alg: k.alg,
      use: k.use,
      x: k.x,
      status: k.status,
      createdAt: k.createdAt,
    })),
  };
}

function issueCertificate(state, prefix, claims) {
  const key = getActiveSigningKey(state);
  const payload = {
    certType: prefix,
    kid: key.kid,
    issuedAt: new Date().toISOString(),
    ...claims,
  };
  const canonical = canonicalStringify(payload);
  const payloadB64 = base64UrlEncode(Buffer.from(canonical, 'utf8'));
  const privKey = crypto.createPrivateKey(key.privatePem);
  const sig = crypto.sign(null, Buffer.from(`${prefix}.${payloadB64}`, 'utf8'), privKey);
  const sigB64 = base64UrlEncode(sig);
  return {
    prefix,
    kid: key.kid,
    certificate: `${prefix}.${payloadB64}.${sigB64}`,
    payload,
  };
}

function verifyCertificateOffline(certificateStr, expectedPrefix, jwks) {
  try {
    const parts = String(certificateStr || '').split('.');
    if (parts.length !== 3) return { valid: false, error: 'INVALID_CERTIFICATE_FORMAT' };
    const [prefix, payloadB64, sigB64] = parts;
    if (expectedPrefix && prefix !== expectedPrefix) {
      return { valid: false, error: `PREFIX_MISMATCH: expected ${expectedPrefix}, got ${prefix}` };
    }
    const payload = JSON.parse(base64UrlDecode(payloadB64).toString('utf8'));
    if (payload.certType !== prefix) {
      return { valid: false, error: 'CERT_TYPE_MISMATCH' };
    }
    const keys = Array.isArray(jwks) ? jwks : (jwks && Array.isArray(jwks.keys) ? jwks.keys : []);
    const matched = keys.find((k) => k.kid === payload.kid);
    if (!matched) return { valid: false, error: 'UNKNOWN_SIGNING_KID' };
    const pubKey = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: matched.x },
      format: 'jwk',
    });
    const ok = crypto.verify(
      null,
      Buffer.from(`${prefix}.${payloadB64}`, 'utf8'),
      pubKey,
      base64UrlDecode(sigB64)
    );
    if (!ok) return { valid: false, error: 'INVALID_ED25519_SIGNATURE' };
    return { valid: true, prefix, kid: matched.kid, payload };
  } catch (err) {
    return { valid: false, error: err.message };
  }
}

function hashPin(pin) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(pin), salt, 32).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPin(pin, storedHash) {
  const [salt, hex] = String(storedHash || '').split(':');
  if (!salt || !hex) return false;
  const derived = crypto.scryptSync(String(pin), salt, 32);
  const expected = Buffer.from(hex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function issuePortalToken(state, claims) {
  const sec = ensureSigningKeys(state);
  const jti = generateId('jti');
  const payload = {
    jti,
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 8 * 3600,
    ...claims,
  };
  const payloadB64 = base64UrlEncode(Buffer.from(canonicalStringify(payload), 'utf8'));
  const sig = crypto
    .createHmac('sha256', sec.portalSecret)
    .update(`GXXP1.${payloadB64}`)
    .digest();
  return {
    jti,
    token: `GXXP1.${payloadB64}.${base64UrlEncode(sig)}`,
    payload,
  };
}

function verifyPortalToken(state, tokenStr) {
  const sec = ensureSigningKeys(state);
  const parts = String(tokenStr || '').split('.');
  if (parts.length !== 3 || parts[0] !== 'GXXP1') {
    return { valid: false, code: 'INVALID_PORTAL_TOKEN' };
  }
  const [, payloadB64, sigB64] = parts;
  const expectedSig = crypto
    .createHmac('sha256', sec.portalSecret)
    .update(`GXXP1.${payloadB64}`)
    .digest();
  const actualSig = base64UrlDecode(sigB64);
  if (actualSig.length !== expectedSig.length || !crypto.timingSafeEqual(actualSig, expectedSig)) {
    return { valid: false, code: 'INVALID_PORTAL_SIGNATURE' };
  }
  let payload;
  try {
    payload = JSON.parse(base64UrlDecode(payloadB64).toString('utf8'));
  } catch {
    return { valid: false, code: 'MALFORMED_PORTAL_PAYLOAD' };
  }
  if (payload.exp && Math.floor(Date.now() / 1000) > payload.exp) {
    return { valid: false, code: 'PORTAL_TOKEN_EXPIRED' };
  }
  if (sec.revokedPortalJtis.includes(payload.jti)) {
    return { valid: false, code: 'PORTAL_TOKEN_REVOKED' };
  }
  const invite = (state.portalInvites || []).find((i) => i.id === payload.inviteId);
  if (!invite || invite.status !== 'ACTIVE') {
    return { valid: false, code: 'PORTAL_INVITE_REVOKED' };
  }
  return { valid: true, payload, invite };
}

function isPrivateOrReservedIpv4(ip) {
  const parts = ip.split('.').map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateOrReservedIpv6(ip) {
  const lower = ip.toLowerCase().replace(/^\[|\]$/g, '');
  if (lower === '::1' || lower === '::') return true;
  if (lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80:')) return true;
  const mappedDec = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mappedDec) return isPrivateOrReservedIpv4(mappedDec[1]);
  const mappedHex = lower.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mappedHex) {
    const hi = parseInt(mappedHex[1], 16);
    const lo = parseInt(mappedHex[2], 16);
    const ipv4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
    return isPrivateOrReservedIpv4(ipv4);
  }
  return false;
}

function hasObfuscatedIpv4Host(rawAuthority) {
  const hostNoPort = rawAuthority.replace(/:\d+$/, '').toLowerCase();
  if (/^\d+$/.test(hostNoPort)) return true;
  if (/^0x[0-9a-f]+$/.test(hostNoPort)) return true;
  const labels = hostNoPort.split('.');
  if (labels.length >= 2 && labels.length <= 4 && labels.every((l) => /^(0x[0-9a-f]+|0[0-7]+|\d+)$/.test(l))) {
    if (labels.some((l) => l.startsWith('0x') || (l.length > 1 && l.startsWith('0')))) return true;
    if (labels.length < 4) return true;
  }
  return false;
}

function validateOutboundUrl(rawUrl, options = {}) {
  const allowLoopback = Boolean(options.allowLoopback);
  const str = String(rawUrl || '').trim();
  if (!str) {
    return { valid: false, code: 'SSRF_EMPTY_URL', error: 'Webhook URL is required' };
  }
  const schemeMatch = str.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//);
  if (!schemeMatch) {
    return { valid: false, code: 'SSRF_INVALID_PROTOCOL', error: 'URL must use http:// or https://' };
  }
  const proto = schemeMatch[1].toLowerCase();
  if (proto !== 'http' && proto !== 'https') {
    return { valid: false, code: 'SSRF_PROTOCOL_BLOCKED', error: `Protocol "${proto}://" is forbidden` };
  }
  const afterScheme = str.slice(schemeMatch[0].length);
  const authority = afterScheme.split(/[/?#]/)[0];
  if (authority.includes('@')) {
    return { valid: false, code: 'SSRF_CREDENTIALS_BLOCKED', error: 'Embedded URL credentials are forbidden' };
  }
  if (!authority.startsWith('[') && hasObfuscatedIpv4Host(authority)) {
    return { valid: false, code: 'SSRF_OBFUSCATED_IP_BLOCKED', error: 'Obfuscated numeric/octal/hex IPv4 hostnames are forbidden' };
  }
  let parsed;
  try {
    parsed = new URL(str);
  } catch {
    return { valid: false, code: 'SSRF_INVALID_URL', error: 'Malformed URL' };
  }
  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const isLoopback = hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1';
  if (isLoopback && allowLoopback) {
    return { valid: true, url: parsed.toString(), hostname };
  }
  if (
    hostname === 'localhost' ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname === 'metadata.google.internal' ||
    hostname === '169.254.169.254'
  ) {
    return { valid: false, code: 'SSRF_INTERNAL_HOST_BLOCKED', error: `Internal/metadata host "${hostname}" is forbidden` };
  }
  const ipType = net.isIP(hostname);
  if (ipType === 4 && isPrivateOrReservedIpv4(hostname)) {
    return { valid: false, code: 'SSRF_PRIVATE_IPV4_BLOCKED', error: `Private/reserved IPv4 "${hostname}" is forbidden` };
  }
  if (ipType === 6 && isPrivateOrReservedIpv6(hostname)) {
    return { valid: false, code: 'SSRF_PRIVATE_IPV6_BLOCKED', error: `Private/reserved IPv6 "${hostname}" is forbidden` };
  }
  return { valid: true, url: parsed.toString(), hostname };
}

function appendAudit(state, action, actor, details = {}) {
  if (!Array.isArray(state.auditLog)) state.auditLog = [];
  const prev = state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1].hash : 'GENESIS';
  const entry = {
    seq: state.auditLog.length + 1,
    timestamp: new Date().toISOString(),
    action,
    actorId: (actor && actor.id) || 'system',
    actorName: (actor && actor.name) || 'System',
    actorRole: (actor && actor.role) || 'SYSTEM',
    siteScope: (actor && actor.siteScope) || 'ALL',
    details,
    prevHash: prev,
  };
  entry.hash = sha256Hex(canonicalStringify(entry));
  state.auditLog.push(entry);
  return entry;
}

function verifyAuditChain(auditLog) {
  if (!Array.isArray(auditLog)) return { valid: false, count: 0, brokenAt: 0 };
  let expectedPrev = 'GENESIS';
  for (let i = 0; i < auditLog.length; i += 1) {
    const item = auditLog[i];
    if (item.prevHash !== expectedPrev) {
      return { valid: false, count: auditLog.length, brokenAt: i };
    }
    const copy = { ...item };
    delete copy.hash;
    const recomputed = sha256Hex(canonicalStringify(copy));
    if (recomputed !== item.hash) {
      return { valid: false, count: auditLog.length, brokenAt: i };
    }
    expectedPrev = item.hash;
  }
  return { valid: true, count: auditLog.length, headHash: expectedPrev };
}

function csvCell(val) {
  let str = val === null || val === undefined ? '' : String(val);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    str = `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function escapeHtml(value) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

module.exports = {
  ROLE_PERMISSIONS,
  assertNoPrototypePollution,
  hasPermission,
  canAccessSiteScope,
  securityHeaders,
  canonicalStringify,
  sha256Hex,
  generateId,
  base64UrlEncode,
  base64UrlDecode,
  createEd25519KeyRecord,
  ensureSigningKeys,
  getActiveSigningKey,
  rotateSigningKeys,
  getJwks,
  issueCertificate,
  verifyCertificateOffline,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  validateOutboundUrl,
  appendAudit,
  verifyAuditChain,
  csvCell,
  escapeHtml,
};
