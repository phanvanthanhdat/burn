'use strict';

const crypto = require('node:crypto');
const net = require('node:net');

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const ROLE_PERMISSIONS = {
  ADMIN: new Set(['*']),
  TRADE_CFO: new Set([
    'overview:read',
    'importers:read',
    'importers:write',
    'installations:read',
    'installations:write',
    'installations:certify',
    'shipments:read',
    'shipments:write',
    'certificates:read',
    'certificates:write',
    'declarations:read',
    'declarations:write',
    'declarations:certify',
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
  CBAM_COMPLIANCE_MGR: new Set([
    'overview:read',
    'importers:read',
    'importers:write',
    'installations:read',
    'installations:write',
    'installations:certify',
    'shipments:read',
    'shipments:write',
    'certificates:read',
    'certificates:write',
    'declarations:read',
    'declarations:write',
    'declarations:certify',
    'waivers:read',
    'waivers:write',
    'waivers:approve',
    'radar:run',
    'vault:read',
    'vault:write',
    'vault:decrypt',
    'portal:admin',
    'exports:read',
    'audit:read',
  ]),
  CUSTOMS_SPECIALIST: new Set([
    'overview:read',
    'importers:read',
    'installations:read',
    'installations:write',
    'shipments:read',
    'shipments:write',
    'certificates:read',
    'declarations:read',
    'declarations:write',
    'waivers:read',
    'waivers:write',
    'vault:read',
    'vault:write',
    'portal:admin',
    'exports:read',
    'audit:read',
  ]),
  EU_MEMBER_STATE_MGR: new Set([
    'overview:read',
    'importers:read',
    'importers:write',
    'installations:read',
    'installations:write',
    'shipments:read',
    'shipments:write',
    'certificates:read',
    'declarations:read',
    'declarations:write',
    'waivers:read',
    'vault:read',
    'vault:write',
    'exports:read',
    'audit:read',
  ]),
  VERIFIER_AUDITOR: new Set([
    'overview:read',
    'importers:read',
    'installations:read',
    'shipments:read',
    'certificates:read',
    'declarations:read',
    'waivers:read',
    'vault:read',
    'exports:read',
    'audit:read',
  ]),
};

function randomId(prefix) {
  return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value ?? '')).digest('hex');
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(typeof value === 'bigint' ? value.toString() : value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

function hasForbiddenKey(value, depth = 0) {
  if (depth > 25 || value === null || typeof value !== 'object') return false;
  if (Array.isArray(value)) {
    for (const item of value) {
      if (hasForbiddenKey(item, depth + 1)) return true;
    }
    return false;
  }
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_KEYS.has(key)) return true;
    if (hasForbiddenKey(value[key], depth + 1)) return true;
  }
  return false;
}

function parseSafeJson(raw) {
  if (!raw || !raw.trim()) return {};
  let parsed;
  try {
    parsed = JSON.parse(raw, (key, value) => {
      if (FORBIDDEN_KEYS.has(key)) {
        const err = new Error(`Forbidden key "${key}" detected in JSON payload`);
        err.code = 'PROTOTYPE_POLLUTION_BLOCKED';
        err.statusCode = 400;
        throw err;
      }
      return value;
    });
  } catch (err) {
    if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') throw err;
    const parseErr = new Error('Invalid JSON request body');
    parseErr.code = 'INVALID_JSON';
    parseErr.statusCode = 400;
    throw parseErr;
  }
  if (hasForbiddenKey(parsed)) {
    const err = new Error('Forbidden prototype key detected in JSON payload');
    err.code = 'PROTOTYPE_POLLUTION_BLOCKED';
    err.statusCode = 400;
    throw err;
  }
  return parsed;
}

function generateEd25519KeyRecord(kid) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicJwk = publicKey.export({ format: 'jwk' });
  const publicPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  return {
    kid: kid || randomId('cbkey'),
    alg: 'EdDSA',
    crv: 'Ed25519',
    kty: 'OKP',
    use: 'sig',
    x: publicJwk.x,
    publicPem,
    privatePem,
    createdAt: new Date().toISOString(),
    status: 'ACTIVE',
  };
}

function ensureSigningKeys(state) {
  if (!state.signingKeys || !state.signingKeys.active) {
    state.signingKeys = {
      active: generateEd25519KeyRecord('cb_ed25519_v1'),
      previous: [],
    };
  }
  return state.signingKeys;
}

function rotateSigningKey(state) {
  ensureSigningKeys(state);
  const oldActive = { ...state.signingKeys.active, status: 'RETIRED', retiredAt: new Date().toISOString() };
  const version = (state.signingKeys.previous.length || 0) + 2;
  state.signingKeys.previous.unshift(oldActive);
  state.signingKeys.previous = state.signingKeys.previous.slice(0, 4);
  state.signingKeys.active = generateEd25519KeyRecord(`cb_ed25519_v${version}`);
  return state.signingKeys.active;
}

function buildPublicJwks(state) {
  ensureSigningKeys(state);
  const all = [state.signingKeys.active, ...(state.signingKeys.previous || [])].filter(Boolean);
  return {
    keys: all.map((k) => ({
      kid: k.kid,
      kty: 'OKP',
      crv: 'Ed25519',
      alg: 'EdDSA',
      use: 'sig',
      x: k.x,
      status: k.status,
      createdAt: k.createdAt,
    })),
  };
}

function signEd25519Token(state, prefix, payload) {
  ensureSigningKeys(state);
  const keyRec = state.signingKeys.active;
  const envelope = {
    prefix,
    kid: keyRec.kid,
    iat: new Date().toISOString(),
    payload,
  };
  const encoded = Buffer.from(canonicalJson(envelope), 'utf8').toString('base64url');
  const signingInput = `${prefix}.${encoded}`;
  const sig = crypto.sign(null, Buffer.from(signingInput, 'utf8'), keyRec.privatePem).toString('base64url');
  return {
    token: `${signingInput}.${sig}`,
    kid: keyRec.kid,
    prefix,
    issuedAt: envelope.iat,
    digest: sha256Hex(signingInput),
  };
}

function verifyEd25519TokenWithJwks(token, expectedPrefix, jwks) {
  if (typeof token !== 'string') return { valid: false, error: 'TOKEN_NOT_STRING' };
  const parts = token.split('.');
  if (parts.length !== 3) return { valid: false, error: 'INVALID_TOKEN_FORMAT' };
  const [prefix, encoded, sigB64] = parts;
  if (expectedPrefix && prefix !== expectedPrefix) {
    return { valid: false, error: 'PREFIX_MISMATCH' };
  }
  let envelope;
  try {
    envelope = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, error: 'INVALID_PAYLOAD_ENCODING' };
  }
  const keys = Array.isArray(jwks?.keys) ? jwks.keys : [];
  const jwk = keys.find((k) => k.kid === envelope.kid);
  if (!jwk) return { valid: false, error: 'UNKNOWN_KID' };
  try {
    const pubKey = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
      format: 'jwk',
    });
    const ok = crypto.verify(null, Buffer.from(`${prefix}.${encoded}`, 'utf8'), pubKey, Buffer.from(sigB64, 'base64url'));
    if (!ok) return { valid: false, error: 'SIGNATURE_INVALID' };
    return { valid: true, prefix, kid: envelope.kid, iat: envelope.iat, payload: envelope.payload };
  } catch {
    return { valid: false, error: 'VERIFICATION_EXCEPTION' };
  }
}

function hashPin(pin) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(pin), salt, 32).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPin(pin, storedHash) {
  if (!pin || !storedHash || !storedHash.includes(':')) return false;
  const [salt, expectedHex] = storedHash.split(':');
  const actual = crypto.scryptSync(String(pin), salt, 32);
  const expected = Buffer.from(expectedHex, 'hex');
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

function signPortalToken(portalSecret, payload) {
  const jti = randomId('cbjti');
  const exp = Date.now() + 8 * 3600 * 1000;
  const body = { ...payload, jti, exp, iat: Date.now() };
  const encoded = Buffer.from(canonicalJson(body), 'utf8').toString('base64url');
  const input = `CBSP1.${encoded}`;
  const sig = crypto.createHmac('sha256', portalSecret).update(input).digest('base64url');
  return { token: `${input}.${sig}`, jti, exp };
}

function verifyPortalToken(portalSecret, token, revokedJtis) {
  if (typeof token !== 'string') return { valid: false, code: 'PORTAL_TOKEN_MISSING' };
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'CBSP1') return { valid: false, code: 'PORTAL_TOKEN_INVALID' };
  const input = `${parts[0]}.${parts[1]}`;
  const expected = crypto.createHmac('sha256', portalSecret).update(input).digest();
  const actual = Buffer.from(parts[2], 'base64url');
  if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) {
    return { valid: false, code: 'PORTAL_SIGNATURE_INVALID' };
  }
  let payload;
  try {
    payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch {
    return { valid: false, code: 'PORTAL_PAYLOAD_CORRUPT' };
  }
  if (payload.exp && Date.now() > payload.exp) return { valid: false, code: 'PORTAL_TOKEN_EXPIRED' };
  if (revokedJtis && revokedJtis.includes(payload.jti)) return { valid: false, code: 'PORTAL_TOKEN_REVOKED' };
  return { valid: true, payload };
}

function hasPermission(actor, permission) {
  if (!actor || !actor.role) return false;
  const perms = ROLE_PERMISSIONS[actor.role];
  if (!perms) return false;
  return perms.has('*') || perms.has(permission);
}

function canAccessMemberState(actor, memberState) {
  if (!actor) return false;
  if (!Array.isArray(actor.memberStates) || actor.memberStates.length === 0) return true;
  if (!memberState) return false;
  return actor.memberStates.includes(String(memberState).toUpperCase());
}

function authenticateApiKey(state, req) {
  const headerKey = req.headers['x-api-key'];
  const authHeader = req.headers.authorization || '';
  const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  const candidate = String(headerKey || bearer || '').trim();
  if (!candidate) return null;
  const keys = state.apiKeys || [];
  for (const rec of keys) {
    if (!rec.active) continue;
    const a = Buffer.from(candidate);
    const b = Buffer.from(rec.key);
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
      return {
        id: rec.id,
        name: rec.name,
        email: rec.email,
        role: rec.role,
        memberStates: rec.memberStates || [],
      };
    }
  }
  return null;
}

function appendAudit(state, actor, action, targetType, targetId, details = {}) {
  if (!Array.isArray(state.auditLog)) state.auditLog = [];
  const prevHash = state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1].hash : '0'.repeat(64);
  const entry = {
    seq: state.auditLog.length + 1,
    id: randomId('aud'),
    timestamp: new Date().toISOString(),
    actorId: actor?.id || 'system',
    actorRole: actor?.role || 'SYSTEM',
    actorName: actor?.name || 'System',
    action,
    targetType,
    targetId,
    details,
    prevHash,
  };
  entry.hash = sha256Hex(canonicalJson(entry));
  state.auditLog.push(entry);
  return entry;
}

function verifyAuditChain(auditLog) {
  const entries = Array.isArray(auditLog) ? auditLog : [];
  let expectedPrev = '0'.repeat(64);
  for (let i = 0; i < entries.length; i += 1) {
    const item = entries[i];
    if (item.prevHash !== expectedPrev) {
      return { valid: false, brokenAtSeq: item.seq || i + 1, reason: 'PREV_HASH_MISMATCH' };
    }
    const clone = { ...item };
    const claimedHash = clone.hash;
    delete clone.hash;
    const computed = sha256Hex(canonicalJson(clone));
    if (computed !== claimedHash) {
      return { valid: false, brokenAtSeq: item.seq || i + 1, reason: 'ENTRY_HASH_MISMATCH' };
    }
    expectedPrev = claimedHash;
  }
  return { valid: true, count: entries.length, headHash: expectedPrev };
}

function isPrivateOrReservedIpv4(ip) {
  const parts = ip.split('.').map((p) => Number(p));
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
  const norm = ip.toLowerCase().replace(/^\[|\]$/g, '');
  if (norm === '::' || norm === '::1') return true;
  if (norm.startsWith('fe80:') || norm.startsWith('fc') || norm.startsWith('fd')) return true;
  if (norm.startsWith('::ffff:')) {
    const tail = norm.slice(7);
    if (net.isIPv4(tail)) return isPrivateOrReservedIpv4(tail);
    const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(tail);
    if (hexMatch) {
      const hi = parseInt(hexMatch[1], 16);
      const lo = parseInt(hexMatch[2], 16);
      const dotted = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
      return isPrivateOrReservedIpv4(dotted);
    }
    return true;
  }
  return false;
}

function extractRawHost(rawUrl) {
  const m = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]+)/.exec(String(rawUrl || '').trim());
  if (!m) return null;
  let authority = m[1];
  const atIdx = authority.lastIndexOf('@');
  if (atIdx !== -1) authority = authority.slice(atIdx + 1);
  if (authority.startsWith('[')) {
    const endBracket = authority.indexOf(']');
    return endBracket !== -1 ? authority.slice(0, endBracket + 1) : authority;
  }
  const colonIdx = authority.indexOf(':');
  return colonIdx !== -1 ? authority.slice(0, colonIdx) : authority;
}

function isObfuscatedIpHost(rawHost) {
  if (!rawHost) return false;
  const h = rawHost.toLowerCase();
  if (/^\d+$/.test(h)) return true;
  if (/^0x[0-9a-f]+$/.test(h)) return true;
  if (/^0[0-7]+$/.test(h)) return true;
  const parts = h.split('.');
  if (parts.length >= 2 && parts.length <= 4 && parts.every((p) => /^(0x[0-9a-f]+|0[0-7]+|\d+)$/.test(p))) {
    if (parts.some((p) => p.startsWith('0x') || (p.length > 1 && p.startsWith('0')))) return true;
    if (parts.length < 4) return true;
  }
  return false;
}

function validateOutboundUrl(rawUrl, options = {}) {
  const allowLoopback = Boolean(options.allowLoopback);
  const str = String(rawUrl || '').trim();
  if (!str) return { allowed: false, code: 'SSRF_EMPTY_URL' };
  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(str);
  if (!schemeMatch) return { allowed: false, code: 'SSRF_INVALID_URL' };
  const scheme = schemeMatch[1].toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') {
    return { allowed: false, code: 'SSRF_SCHEME_BLOCKED' };
  }
  const rawHost = extractRawHost(str);
  if (!rawHost) return { allowed: false, code: 'SSRF_MISSING_HOST' };
  if (isObfuscatedIpHost(rawHost)) {
    return { allowed: false, code: 'SSRF_OBFUSCATED_IP_BLOCKED' };
  }
  let parsed;
  try {
    parsed = new URL(str);
  } catch {
    return { allowed: false, code: 'SSRF_PARSE_FAILED' };
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (host === 'metadata.google.internal' || host === '169.254.169.254' || host.endsWith('.internal')) {
    return { allowed: false, code: 'SSRF_METADATA_BLOCKED' };
  }
  if (host === 'localhost' || host.endsWith('.localhost')) {
    if (allowLoopback) return { allowed: true, parsed };
    return { allowed: false, code: 'SSRF_LOOPBACK_BLOCKED' };
  }
  const ipKind = net.isIP(host);
  if (ipKind === 4) {
    if (host.startsWith('127.') && allowLoopback) return { allowed: true, parsed };
    if (isPrivateOrReservedIpv4(host)) return { allowed: false, code: 'SSRF_PRIVATE_IPV4_BLOCKED' };
  } else if (ipKind === 6) {
    if (host === '::1' && allowLoopback) return { allowed: true, parsed };
    if (isPrivateOrReservedIpv6(host)) return { allowed: false, code: 'SSRF_PRIVATE_IPV6_BLOCKED' };
  }
  return { allowed: true, parsed };
}

function setSecurityHeaders(res) {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
}

module.exports = {
  ROLE_PERMISSIONS,
  randomId,
  sha256Hex,
  canonicalJson,
  hasForbiddenKey,
  parseSafeJson,
  ensureSigningKeys,
  rotateSigningKey,
  buildPublicJwks,
  signEd25519Token,
  verifyEd25519TokenWithJwks,
  hashPin,
  verifyPin,
  signPortalToken,
  verifyPortalToken,
  hasPermission,
  canAccessMemberState,
  authenticateApiKey,
  appendAudit,
  verifyAuditChain,
  validateOutboundUrl,
  setSecurityHeaders,
};
