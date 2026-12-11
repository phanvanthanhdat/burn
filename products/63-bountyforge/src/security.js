'use strict';

const crypto = require('node:crypto');
const net = require('node:net');

const CERT_PREFIXES = new Set(['BFVD1', 'BFPT1', 'BFSH1', 'BFWA1', 'BFPS1']);

const ROLES = Object.freeze({
  admin: { prefix: 'bf_adm_', level: 100 },
  ciso: { prefix: 'bf_ciso_', level: 85 },
  triage_lead: { prefix: 'bf_tri_', level: 75 },
  finance: { prefix: 'bf_fin_', level: 70 },
  researcher: { prefix: 'bf_res_', level: 30 },
  observer: { prefix: 'bf_obs_', level: 10 }
});

const SECURITY_HEADERS = Object.freeze({
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'geolocation=(), microphone=(), camera=()',
  'Cache-Control': 'no-store',
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
});

function genId(prefix = 'id') {
  return `${prefix}_${crypto.randomBytes(8).toString('hex')}`;
}

function nowIso() {
  return new Date().toISOString();
}

function sha256Hex(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

function timingSafeEqualStr(a, b) {
  const ba = Buffer.from(String(a || ''), 'utf8');
  const bb = Buffer.from(String(b || ''), 'utf8');
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function sanitizeObject(value, depth = 0) {
  if (depth > 25) {
    throw Object.assign(new Error('JSON nesting depth limit exceeded'), { statusCode: 400, code: 'NESTING_LIMIT' });
  }
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((item) => sanitizeObject(item, depth + 1));
  const out = Object.create(null);
  for (const [k, v] of Object.entries(value)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
      throw Object.assign(new Error(`Forbidden key "${k}" detected`), {
        statusCode: 400,
        code: 'PROTOTYPE_POLLUTION_BLOCKED'
      });
    }
    out[k] = sanitizeObject(v, depth + 1);
  }
  return Object.assign({}, out);
}

function generateEd25519Keypair(kid) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicJwk = publicKey.export({ format: 'jwk' });
  const privatePem = privateKey.export({ format: 'pem', type: 'pkcs8' });
  const publicPem = publicKey.export({ format: 'pem', type: 'spki' });
  const keyId = kid || `bfk_${crypto.randomBytes(6).toString('hex')}`;
  return {
    kid: keyId,
    alg: 'EdDSA',
    kty: 'OKP',
    crv: 'Ed25519',
    x: publicJwk.x,
    publicPem,
    privatePem,
    createdAt: nowIso(),
    status: 'active'
  };
}

function ensureCryptoKeys(state) {
  if (!state.crypto) state.crypto = {};
  if (!Array.isArray(state.crypto.signingKeys) || state.crypto.signingKeys.length === 0) {
    state.crypto.signingKeys = [generateEd25519Keypair('bfk_primary_v1')];
  }
  if (!state.crypto.activeSigningKid) {
    state.crypto.activeSigningKid = state.crypto.signingKeys[0].kid;
  }
  if (!state.crypto.portalSecret) {
    state.crypto.portalSecret = crypto.randomBytes(32).toString('hex');
  }
  if (!state.crypto.keks || Object.keys(state.crypto.keks).length === 0) {
    state.crypto.keks = {
      'kek-v1': crypto.randomBytes(32).toString('base64')
    };
    state.crypto.activeKekId = 'kek-v1';
  }
  if (!Array.isArray(state.crypto.revokedPortalJtis)) {
    state.crypto.revokedPortalJtis = [];
  }
}

function getActiveSigningKey(state) {
  ensureCryptoKeys(state);
  const found = state.crypto.signingKeys.find((k) => k.kid === state.crypto.activeSigningKid);
  return found || state.crypto.signingKeys[0];
}

function rotateSigningKey(state) {
  ensureCryptoKeys(state);
  const nextNum = state.crypto.signingKeys.length + 1;
  const newKey = generateEd25519Keypair(`bfk_rot_v${nextNum}_${crypto.randomBytes(3).toString('hex')}`);
  for (const k of state.crypto.signingKeys) {
    if (k.status === 'active') k.status = 'previous';
  }
  state.crypto.signingKeys.push(newKey);
  state.crypto.activeSigningKid = newKey.kid;
  return {
    activeKid: newKey.kid,
    totalKeys: state.crypto.signingKeys.length,
    jwksCount: state.crypto.signingKeys.length
  };
}

function getPublicJwks(state) {
  ensureCryptoKeys(state);
  return {
    keys: state.crypto.signingKeys.map((k) => ({
      kid: k.kid,
      kty: 'OKP',
      crv: 'Ed25519',
      alg: 'EdDSA',
      use: 'sig',
      x: k.x,
      status: k.status,
      createdAt: k.createdAt
    }))
  };
}

function signCertificate(state, prefix, payload) {
  if (!CERT_PREFIXES.has(prefix)) {
    throw new Error(`Unsupported certificate prefix: ${prefix}`);
  }
  const key = getActiveSigningKey(state);
  const header = {
    prefix,
    alg: 'EdDSA',
    kid: key.kid,
    issuedAt: nowIso()
  };
  const body = Object.assign({}, payload, { certId: payload.certId || genId(prefix.toLowerCase()) });
  const headerB64 = Buffer.from(canonicalJson(header), 'utf8').toString('base64url');
  const payloadB64 = Buffer.from(canonicalJson(body), 'utf8').toString('base64url');
  const signingInput = `${prefix}.${headerB64}.${payloadB64}`;
  const sig = crypto.sign(null, Buffer.from(signingInput, 'utf8'), key.privatePem);
  const sigB64 = sig.toString('base64url');
  const token = `${signingInput}.${sigB64}`;
  return {
    certId: body.certId,
    prefix,
    kid: key.kid,
    issuedAt: header.issuedAt,
    payloadSha256: sha256Hex(canonicalJson(body)),
    token,
    payload: body
  };
}

function verifyCertificateToken(token, jwks) {
  try {
    if (typeof token !== 'string') return { valid: false, reason: 'TOKEN_NOT_STRING' };
    const parts = token.split('.');
    if (parts.length !== 4) return { valid: false, reason: 'MALFORMED_TOKEN' };
    const [prefix, headerB64, payloadB64, sigB64] = parts;
    if (!CERT_PREFIXES.has(prefix)) return { valid: false, reason: 'UNKNOWN_PREFIX' };
    const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    const keys = Array.isArray(jwks && jwks.keys) ? jwks.keys : [];
    const jwk = keys.find((k) => k.kid === header.kid);
    if (!jwk) return { valid: false, reason: 'UNKNOWN_KID' };
    const pubKey = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
      format: 'jwk'
    });
    const signingInput = `${prefix}.${headerB64}.${payloadB64}`;
    const ok = crypto.verify(null, Buffer.from(signingInput, 'utf8'), pubKey, Buffer.from(sigB64, 'base64url'));
    if (!ok) return { valid: false, reason: 'INVALID_SIGNATURE' };
    return { valid: true, prefix, header, payload };
  } catch (err) {
    return { valid: false, reason: 'VERIFY_EXCEPTION', detail: err.message };
  }
}

function encryptAesGcm(plaintext, kekBase64, aadString) {
  const key = Buffer.from(kekBase64, 'base64');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(String(aadString), 'utf8'));
  const ct = Buffer.concat([cipher.update(Buffer.from(String(plaintext), 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    iv: iv.toString('base64'),
    ciphertext: ct.toString('base64'),
    authTag: tag.toString('base64')
  };
}

function decryptAesGcm(enc, kekBase64, aadString) {
  const key = Buffer.from(kekBase64, 'base64');
  const iv = Buffer.from(enc.iv, 'base64');
  const ct = Buffer.from(enc.ciphertext, 'base64');
  const tag = Buffer.from(enc.authTag, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(Buffer.from(String(aadString), 'utf8'));
  decipher.setAuthTag(tag);
  const plain = Buffer.concat([decipher.update(ct), decipher.final()]);
  return plain.toString('utf8');
}

function hashPin(pin) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(pin), salt, 32).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifyPin(pin, storedHash) {
  if (typeof storedHash !== 'string' || !storedHash.startsWith('scrypt$')) return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3) return false;
  const [, salt, expected] = parts;
  const actual = crypto.scryptSync(String(pin), salt, 32).toString('hex');
  return timingSafeEqualStr(actual, expected);
}

function issuePortalToken(state, portalSlug, researcherId, ttlSeconds = 3600) {
  ensureCryptoKeys(state);
  const jti = genId('jti');
  const exp = Math.floor(Date.now() / 1000) + ttlSeconds;
  const payload = { jti, slug: portalSlug, researcherId, exp, iat: Math.floor(Date.now() / 1000) };
  const bodyB64 = Buffer.from(canonicalJson(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', state.crypto.portalSecret).update(`BFRP1.${bodyB64}`).digest('base64url');
  return {
    token: `BFRP1.${bodyB64}.${sig}`,
    jti,
    expiresAt: new Date(exp * 1000).toISOString()
  };
}

function verifyPortalToken(state, token, expectedSlug) {
  ensureCryptoKeys(state);
  if (typeof token !== 'string' || !token.startsWith('BFRP1.')) {
    return { valid: false, code: 'PORTAL_TOKEN_INVALID' };
  }
  const parts = token.split('.');
  if (parts.length !== 3) return { valid: false, code: 'PORTAL_TOKEN_MALFORMED' };
  const [, bodyB64, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', state.crypto.portalSecret).update(`BFRP1.${bodyB64}`).digest('base64url');
  if (!timingSafeEqualStr(sig, expectedSig)) return { valid: false, code: 'PORTAL_TOKEN_BAD_SIG' };
  let payload;
  try {
    payload = JSON.parse(Buffer.from(bodyB64, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, code: 'PORTAL_TOKEN_BAD_JSON' };
  }
  if (expectedSlug && payload.slug !== expectedSlug) return { valid: false, code: 'PORTAL_SLUG_MISMATCH' };
  if (payload.exp < Math.floor(Date.now() / 1000)) return { valid: false, code: 'PORTAL_TOKEN_EXPIRED' };
  if (state.crypto.revokedPortalJtis.includes(payload.jti)) return { valid: false, code: 'TOKEN_REVOKED' };
  return { valid: true, payload };
}

function revokePortalJti(state, jti) {
  ensureCryptoKeys(state);
  if (jti && !state.crypto.revokedPortalJtis.includes(jti)) {
    state.crypto.revokedPortalJtis.push(jti);
  }
}

function isPrivateIpv4(ip) {
  const octets = ip.split('.').map(Number);
  if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = octets;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function decodeIpv4MappedIpv6(host) {
  const clean = host.replace(/^\[|\]$/g, '').toLowerCase();
  const dotted = clean.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (dotted) return dotted[1];
  const hexPair = clean.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hexPair) {
    const hi = parseInt(hexPair[1], 16);
    const lo = parseInt(hexPair[2], 16);
    return `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
  }
  return null;
}

function validateOutboundUrl(rawUrl, options = {}) {
  const allowLocalhost = Boolean(options.allowLocalhost);
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0 || rawUrl.length > 2048) {
    return { ok: false, code: 'SSRF_INVALID_URL', reason: 'URL must be a non-empty string under 2048 chars' };
  }
  const trimmed = rawUrl.trim();
  const protoMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  if (!protoMatch) {
    return { ok: false, code: 'SSRF_INVALID_URL', reason: 'Missing URL scheme' };
  }
  const rawScheme = protoMatch[1].toLowerCase();
  if (rawScheme !== 'http' && rawScheme !== 'https') {
    return { ok: false, code: 'SSRF_PROTOCOL_BLOCKED', reason: 'Only http/https protocols are allowed' };
  }
  const authorityMatch = trimmed.match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]+)/);
  if (!authorityMatch) {
    return { ok: false, code: 'SSRF_INVALID_URL', reason: 'Malformed URL authority' };
  }
  const rawAuthority = authorityMatch[1];
  if (rawAuthority.includes('@')) {
    return { ok: false, code: 'SSRF_CREDENTIALS_BLOCKED', reason: 'Embedded URL credentials are forbidden' };
  }
  const rawHost = rawAuthority.startsWith('[')
    ? rawAuthority.slice(0, rawAuthority.indexOf(']') + 1)
    : rawAuthority.split(':')[0];

  if (/^0x[0-9a-f]+$/i.test(rawHost) || /^\d+$/.test(rawHost)) {
    return { ok: false, code: 'SSRF_NUMERIC_HOST_BLOCKED', reason: 'Decimal/hex integer hostnames are forbidden' };
  }
  if (/^0\d+(\.\d+){1,3}$/.test(rawHost) || rawHost.split('.').some((part) => /^0\d+$/.test(part))) {
    return { ok: false, code: 'SSRF_OCTAL_HOST_BLOCKED', reason: 'Octal-encoded IPv4 hostnames are forbidden' };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, code: 'SSRF_INVALID_URL', reason: 'URL parsing failed' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, code: 'SSRF_PROTOCOL_BLOCKED', reason: 'Only http/https protocols are allowed' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, code: 'SSRF_CREDENTIALS_BLOCKED', reason: 'Embedded URL credentials are forbidden' };
  }

  const hostname = parsed.hostname.toLowerCase();
  const unbracketed = hostname.replace(/^\[|\]$/g, '');

  if (allowLocalhost && (unbracketed === '127.0.0.1' || unbracketed === 'localhost' || unbracketed === '::1')) {
    return { ok: true, url: parsed.toString() };
  }

  if (
    unbracketed === 'localhost' ||
    unbracketed.endsWith('.localhost') ||
    unbracketed.endsWith('.local') ||
    unbracketed.endsWith('.internal') ||
    unbracketed === 'metadata.google.internal' ||
    unbracketed === 'metadata'
  ) {
    return { ok: false, code: 'SSRF_LOCAL_HOST_BLOCKED', reason: 'Local/internal hostnames are blocked' };
  }

  const mappedIpv4 = decodeIpv4MappedIpv6(unbracketed);
  if (mappedIpv4) {
    if (mappedIpv4 === '169.254.169.254') {
      return { ok: false, code: 'SSRF_METADATA_BLOCKED', reason: 'Cloud metadata IPv4-mapped IPv6 is blocked' };
    }
    if (isPrivateIpv4(mappedIpv4)) {
      return { ok: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: 'Private IPv4-mapped IPv6 address is blocked' };
    }
  }

  const ipType = net.isIP(unbracketed);
  if (ipType === 4) {
    if (unbracketed === '169.254.169.254') {
      return { ok: false, code: 'SSRF_METADATA_BLOCKED', reason: 'Cloud metadata endpoint is blocked' };
    }
    if (isPrivateIpv4(unbracketed)) {
      return { ok: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: 'Private/loopback IPv4 range is blocked' };
    }
  } else if (ipType === 6) {
    if (
      unbracketed === '::1' ||
      unbracketed === '::' ||
      unbracketed.startsWith('fc') ||
      unbracketed.startsWith('fd') ||
      unbracketed.startsWith('fe80')
    ) {
      return { ok: false, code: 'SSRF_PRIVATE_IPV6_BLOCKED', reason: 'Loopback/ULA/link-local IPv6 is blocked' };
    }
  }

  return { ok: true, url: parsed.toString() };
}

const SECRET_PATTERNS = [
  { type: 'AWS_ACCESS_KEY', re: /\bAKIA[0-9A-Z]{16}\b/g },
  { type: 'STRIPE_KEY', re: /\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z_]{16,99}\b/g },
  { type: 'GITHUB_PAT', re: /\bgh[pousr]_[0-9a-zA-Z]{20,60}\b/g },
  { type: 'PRIVATE_KEY_PEM', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  { type: 'US_SSN', re: /\b\d{3}-\d{2}-\d{4}\b/g },
  { type: 'BEARER_JWT', re: /\beyJ[A-Za-z0-9_-]{10,80}\.[A-Za-z0-9_-]{10,120}\.[A-Za-z0-9_-]{10,120}\b/g }
];

function scanSecretsInText(text) {
  const input = String(text || '');
  const findings = [];
  for (const rule of SECRET_PATTERNS) {
    const matches = input.match(rule.re);
    if (matches && matches.length > 0) {
      findings.push({ type: rule.type, count: matches.length });
    }
  }
  return findings;
}

function scrubSecretsInText(text) {
  let out = String(text || '');
  for (const rule of SECRET_PATTERNS) {
    out = out.replace(rule.re, `[REDACTED:${rule.type}]`);
  }
  return out;
}

function deepScrubSecrets(value, depth = 0) {
  if (depth > 20 || value === null || value === undefined) return value;
  if (typeof value === 'string') return scrubSecretsInText(value);
  if (Array.isArray(value)) return value.map((item) => deepScrubSecrets(item, depth + 1));
  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = deepScrubSecrets(v, depth + 1);
    }
    return out;
  }
  return value;
}

function createApiKey(state, { name, role, actorEmail, scopedResearcherId = null }) {
  if (!ROLES[role]) {
    throw Object.assign(new Error(`Invalid role: ${role}`), { statusCode: 400, code: 'INVALID_ROLE' });
  }
  const rawKey = `${ROLES[role].prefix}${crypto.randomBytes(18).toString('hex')}`;
  const record = {
    id: genId('key'),
    name: String(name || `${role}-key`).slice(0, 80),
    role,
    actorEmail: String(actorEmail || `${role}@bountyforge.local`).toLowerCase(),
    scopedResearcherId: scopedResearcherId || null,
    keyHash: sha256Hex(rawKey),
    keyPrefix: rawKey.slice(0, 14),
    active: true,
    createdAt: nowIso()
  };
  if (!Array.isArray(state.apiKeys)) state.apiKeys = [];
  state.apiKeys.push(record);
  return { record, rawKey };
}

function authenticateApiKey(state, authHeader, xApiKey) {
  let raw = '';
  if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
    raw = authHeader.slice(7).trim();
  } else if (typeof xApiKey === 'string') {
    raw = xApiKey.trim();
  }
  if (!raw) return null;
  const h = sha256Hex(raw);
  const found = (state.apiKeys || []).find((k) => k.active && timingSafeEqualStr(k.keyHash, h));
  if (!found) return null;
  return {
    keyId: found.id,
    role: found.role,
    email: found.actorEmail,
    scopedResearcherId: found.scopedResearcherId || null,
    name: found.name
  };
}

function hasRole(actor, allowedRoles) {
  if (!actor) return false;
  if (actor.role === 'admin') return true;
  return allowedRoles.includes(actor.role);
}

function appendAudit(state, { action, actor, resourceType, resourceId, details = {} }) {
  if (!Array.isArray(state.auditLog)) state.auditLog = [];
  const prevHash = state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1].entryHash : 'GENESIS_BOUNTYFORGE';
  const entry = {
    seq: state.auditLog.length + 1,
    id: genId('aud'),
    timestamp: nowIso(),
    action,
    actorEmail: typeof actor === 'string' ? actor : (actor && actor.email ? actor.email : 'system'),
    actorRole: typeof actor === 'string' ? 'system' : (actor && actor.role ? actor.role : 'system'),
    resourceType,
    resourceId: String(resourceId || ''),
    details: deepScrubSecrets(details),
    prevHash
  };
  entry.entryHash = sha256Hex(canonicalJson(entry));
  state.auditLog.push(entry);
  return entry;
}

function verifyAuditChain(auditLog) {
  const entries = Array.isArray(auditLog) ? auditLog : [];
  let expectedPrev = 'GENESIS_BOUNTYFORGE';
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (e.prevHash !== expectedPrev) {
      return { valid: false, brokenAtSeq: e.seq || i + 1, reason: 'PREV_HASH_MISMATCH' };
    }
    const copy = Object.assign({}, e);
    delete copy.entryHash;
    const recomputed = sha256Hex(canonicalJson(copy));
    if (!timingSafeEqualStr(recomputed, e.entryHash)) {
      return { valid: false, brokenAtSeq: e.seq || i + 1, reason: 'ENTRY_HASH_MISMATCH' };
    }
    expectedPrev = e.entryHash;
  }
  return { valid: true, totalEntries: entries.length, headHash: expectedPrev };
}

module.exports = {
  CERT_PREFIXES,
  ROLES,
  SECURITY_HEADERS,
  genId,
  nowIso,
  sha256Hex,
  canonicalJson,
  timingSafeEqualStr,
  sanitizeObject,
  generateEd25519Keypair,
  ensureCryptoKeys,
  getActiveSigningKey,
  rotateSigningKey,
  getPublicJwks,
  signCertificate,
  verifyCertificateToken,
  encryptAesGcm,
  decryptAesGcm,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  revokePortalJti,
  validateOutboundUrl,
  scanSecretsInText,
  scrubSecretsInText,
  deepScrubSecrets,
  createApiKey,
  authenticateApiKey,
  hasRole,
  appendAudit,
  verifyAuditChain
};
