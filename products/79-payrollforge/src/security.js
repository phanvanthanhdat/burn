'use strict';

const crypto = require('node:crypto');
const net = require('node:net');

const CERT_PREFIXES = new Set(['PFMC1', 'PFPY1', 'PF1099', 'PFWA1', 'PFPS1']);

const FX_MICRO_USD_RATES = {
  USD: 1_000_000n,
  EUR: 1_085_000n,
  GBP: 1_270_000n,
  CAD: 725_000n,
  AUD: 655_000n,
  SGD: 745_000n,
  VND: 39n, // 1 VND = 0.000039 USD -> 100 VND minor = 0.0039 USD
};

const ZERO_DECIMAL_CURRENCIES = new Set(['VND', 'JPY', 'KRW']);

function b64urlEncode(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function b64urlDecode(str) {
  const s = String(str).replace(/-/g, '+').replace(/_/g, '/');
  const pad = s.length % 4 === 0 ? '' : '='.repeat(4 - (s.length % 4));
  return Buffer.from(s + pad, 'base64');
}

function canonicalJson(val) {
  if (val === null || val === undefined) return JSON.stringify(val);
  if (typeof val === 'bigint') return JSON.stringify(val.toString());
  if (Array.isArray(val)) return '[' + val.map((v) => canonicalJson(v)).join(',') + ']';
  if (typeof val === 'object') {
    const keys = Object.keys(val).sort();
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(val[k])).join(',') + '}';
  }
  return JSON.stringify(val);
}

function sha256Hex(input) {
  return crypto.createHash('sha256').update(typeof input === 'string' || Buffer.isBuffer(input) ? input : canonicalJson(input)).digest('hex');
}

function randomId(prefix) {
  return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

function timingSafeStrEq(a, b) {
  const ba = Buffer.from(String(a || ''), 'utf8');
  const bb = Buffer.from(String(b || ''), 'utf8');
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

// --- Exact BigInt integer-cent & bps math ---
function toBigIntCents(value, fieldName = 'amountCents') {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) {
      const err = new Error(`${fieldName} must be an exact integer cent value`);
      err.status = 400;
      err.code = 'INVALID_INTEGER_CENTS';
      throw err;
    }
    return BigInt(value);
  }
  if (typeof value === 'string' && /^-?\d+$/.test(value.trim())) {
    return BigInt(value.trim());
  }
  const err = new Error(`${fieldName} must be an integer cent value`);
  err.status = 400;
  err.code = 'INVALID_INTEGER_CENTS';
  throw err;
}

function mulBpsBigInt(amountCents, bps) {
  const a = toBigIntCents(amountCents, 'amountCents');
  const b = toBigIntCents(bps, 'bps');
  const neg = (a < 0n) !== (b < 0n);
  const absA = a < 0n ? -a : a;
  const absB = b < 0n ? -b : b;
  const rounded = (absA * absB + 5000n) / 10000n;
  return neg ? -rounded : rounded;
}

function convertToUsdCents(amountMinor, currency = 'USD', customMicroRate = null) {
  const cur = String(currency || 'USD').toUpperCase();
  const amt = toBigIntCents(amountMinor, 'amountMinor');
  if (cur === 'USD') return Number(amt);
  const microRate = customMicroRate !== null && customMicroRate !== undefined
    ? toBigIntCents(customMicroRate, 'fxMicroUsdRate')
    : FX_MICRO_USD_RATES[cur];
  if (!microRate || microRate <= 0n) {
    const err = new Error(`Unsupported currency: ${cur}`);
    err.status = 400;
    err.code = 'UNSUPPORTED_CURRENCY';
    throw err;
  }
  // For standard 2-decimal currencies, amountMinor is in cents, so amountMinor * microRate / 1_000_000 gives USD cents.
  // For zero-decimal currencies (VND/JPY/KRW), amountMinor is major units, so multiply by 100n before dividing by 1_000_000n.
  const neg = amt < 0n;
  const absAmt = neg ? -amt : amt;
  const numerator = ZERO_DECIMAL_CURRENCIES.has(cur) ? absAmt * microRate * 100n : absAmt * microRate;
  const usdCents = (numerator + 500_000n) / 1_000_000n;
  return Number(neg ? -usdCents : usdCents);
}

function formatUsdCents(cents) {
  const n = Number(cents || 0);
  const sign = n < 0 ? '-' : '';
  const abs = Math.abs(Math.round(n));
  const dollars = Math.floor(abs / 100);
  const rem = String(abs % 100).padStart(2, '0');
  return `${sign}$${dollars.toLocaleString('en-US')}.${rem}`;
}

// --- Ed25519 Keypair & Dual-Key JWKS ---
function generateEd25519KeyRecord(kidPrefix = 'pfk') {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' });
  const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const jwkPub = publicKey.export({ format: 'jwk' });
  const kid = `${kidPrefix}_${crypto.randomBytes(5).toString('hex')}`;
  return {
    kid,
    kty: 'OKP',
    crv: 'Ed25519',
    use: 'sig',
    alg: 'EdDSA',
    x: jwkPub.x,
    publicKeyPem: pubPem,
    privateKeyPem: privPem,
    createdAt: new Date().toISOString(),
    status: 'ACTIVE',
  };
}

function ensureSigningKeys(state) {
  if (!state.signingKeys || !Array.isArray(state.signingKeys) || state.signingKeys.length === 0) {
    state.signingKeys = [generateEd25519KeyRecord('pfk')];
  }
  return state.signingKeys;
}

function getActiveSigningKey(state) {
  const keys = ensureSigningKeys(state);
  return keys.find((k) => k.status === 'ACTIVE') || keys[0];
}

function rotateSigningKeys(state) {
  const keys = ensureSigningKeys(state);
  for (const k of keys) {
    if (k.status === 'ACTIVE') k.status = 'RETIRED_VERIFY_ONLY';
  }
  const fresh = generateEd25519KeyRecord('pfk');
  keys.unshift(fresh);
  if (keys.length > 5) keys.length = 5;
  return fresh;
}

function getPublicJwks(state) {
  const keys = ensureSigningKeys(state);
  return {
    keys: keys.map((k) => ({
      kid: k.kid,
      kty: k.kty,
      crv: k.crv,
      use: k.use,
      alg: k.alg,
      x: k.x,
      status: k.status,
      createdAt: k.createdAt,
    })),
  };
}

function signCertificate(state, prefix, payload) {
  if (!CERT_PREFIXES.has(prefix)) {
    throw new Error(`Invalid certificate prefix: ${prefix}`);
  }
  const key = getActiveSigningKey(state);
  const header = { alg: 'EdDSA', typ: prefix, kid: key.kid };
  const body = {
    ...payload,
    certType: prefix,
    issuedAt: payload.issuedAt || new Date().toISOString(),
    certId: payload.certId || randomId(prefix.toLowerCase()),
  };
  const h64 = b64urlEncode(canonicalJson(header));
  const p64 = b64urlEncode(canonicalJson(body));
  const signingInput = `${prefix}.${h64}.${p64}`;
  const sig = crypto.sign(null, Buffer.from(signingInput, 'utf8'), key.privateKeyPem);
  const token = `${signingInput}.${b64urlEncode(sig)}`;
  return {
    token,
    certId: body.certId,
    certType: prefix,
    kid: key.kid,
    issuedAt: body.issuedAt,
    payloadSha256: sha256Hex(body),
  };
}

function verifyCertificateToken(token, jwks, expectedPrefix = null) {
  if (typeof token !== 'string') return { valid: false, error: 'INVALID_TOKEN_FORMAT' };
  const parts = token.split('.');
  if (parts.length !== 4) return { valid: false, error: 'INVALID_TOKEN_SEGMENTS' };
  const [prefix, h64, p64, s64] = parts;
  if (!CERT_PREFIXES.has(prefix)) return { valid: false, error: 'UNKNOWN_CERT_PREFIX' };
  if (expectedPrefix && prefix !== expectedPrefix) return { valid: false, error: 'PREFIX_MISMATCH' };
  let header;
  let payload;
  try {
    header = JSON.parse(b64urlDecode(h64).toString('utf8'));
    payload = JSON.parse(b64urlDecode(p64).toString('utf8'));
  } catch {
    return { valid: false, error: 'CORRUPT_JSON' };
  }
  const keyList = Array.isArray(jwks) ? jwks : (jwks && Array.isArray(jwks.keys) ? jwks.keys : []);
  const jwk = keyList.find((k) => k.kid === header.kid);
  if (!jwk) return { valid: false, error: 'UNKNOWN_KID' };
  try {
    const pubKeyObj = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
      format: 'jwk',
    });
    const signingInput = `${prefix}.${h64}.${p64}`;
    const ok = crypto.verify(null, Buffer.from(signingInput, 'utf8'), pubKeyObj, b64urlDecode(s64));
    if (!ok) return { valid: false, error: 'BAD_SIGNATURE' };
    return { valid: true, prefix, kid: header.kid, header, payload };
  } catch {
    return { valid: false, error: 'VERIFY_EXCEPTION' };
  }
}

// --- Salted Scrypt PIN & Contractor Portal Tokens (PFCP1) ---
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
  const derived = crypto.scryptSync(String(pin), salt, 32).toString('hex');
  return timingSafeStrEq(derived, expected);
}

function ensurePortalSecret(state) {
  if (!state.portalHmacSecret) {
    state.portalHmacSecret = crypto.randomBytes(32).toString('hex');
  }
  return state.portalHmacSecret;
}

function signPortalToken(state, claims, ttlSeconds = 7200) {
  const secret = ensurePortalSecret(state);
  const now = Math.floor(Date.now() / 1000);
  const jti = randomId('jti');
  const body = {
    ...claims,
    jti,
    iat: now,
    exp: now + ttlSeconds,
  };
  const p64 = b64urlEncode(canonicalJson(body));
  const sig = crypto.createHmac('sha256', secret).update(`PFCP1.${p64}`).digest();
  return {
    token: `PFCP1.${p64}.${b64urlEncode(sig)}`,
    jti,
    expiresAt: new Date((now + ttlSeconds) * 1000).toISOString(),
  };
}

function verifyPortalToken(state, token) {
  if (typeof token !== 'string') return { valid: false, error: 'MISSING_TOKEN' };
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'PFCP1') return { valid: false, error: 'INVALID_PORTAL_TOKEN' };
  const secret = ensurePortalSecret(state);
  const expectedSig = b64urlEncode(crypto.createHmac('sha256', secret).update(`PFCP1.${parts[1]}`).digest());
  if (!timingSafeStrEq(parts[2], expectedSig)) return { valid: false, error: 'BAD_PORTAL_SIGNATURE' };
  let payload;
  try {
    payload = JSON.parse(b64urlDecode(parts[1]).toString('utf8'));
  } catch {
    return { valid: false, error: 'CORRUPT_PORTAL_PAYLOAD' };
  }
  const now = Math.floor(Date.now() / 1000);
  if (payload.exp && now > payload.exp) return { valid: false, error: 'PORTAL_TOKEN_EXPIRED' };
  const revoked = state.revokedPortalJtis || {};
  if (payload.jti && revoked[payload.jti]) return { valid: false, error: 'PORTAL_TOKEN_REVOKED' };
  return { valid: true, payload };
}

// --- Prototype-Pollution Sanitizer ---
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function assertNoPrototypePollution(obj, pathPrefix = '$') {
  if (!obj || typeof obj !== 'object') return;
  if (Array.isArray(obj)) {
    for (let i = 0; i < obj.length; i += 1) {
      assertNoPrototypePollution(obj[i], `${pathPrefix}[${i}]`);
    }
    return;
  }
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_KEYS.has(key)) {
      const err = new Error(`Prototype-pollution key blocked: ${pathPrefix}.${key}`);
      err.status = 400;
      err.code = 'PROTOTYPE_POLLUTION_BLOCKED';
      throw err;
    }
    assertNoPrototypePollution(obj[key], `${pathPrefix}.${key}`);
  }
}

// --- Hardened Protocol-First + Obfuscated-IP + IPv4-Mapped IPv6 SSRF Defense ---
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
  if (lower === '::1' || lower === '::' || lower === '0:0:0:0:0:0:0:1') return true;
  if (lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80')) return true;
  // IPv4-mapped IPv6 dotted: ::ffff:127.0.0.1
  const dottedMatch = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (dottedMatch) return isPrivateOrReservedIpv4(dottedMatch[1]);
  // IPv4-mapped IPv6 hex: ::ffff:7f00:1 or ::ffff:a9fe:a9fe
  const hexMatch = lower.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hexMatch) {
    const hi = parseInt(hexMatch[1], 16);
    const lo = parseInt(hexMatch[2], 16);
    const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    return isPrivateOrReservedIpv4(ipv4);
  }
  return false;
}

function validateOutboundUrl(rawUrl, options = {}) {
  const allowLocalhost = Boolean(options.allowLocalhost);
  const str = String(rawUrl || '').trim();
  if (!str) {
    const err = new Error('Outbound URL is required');
    err.status = 400;
    err.code = 'SSRF_INVALID_URL';
    throw err;
  }
  // 1. Protocol-first check BEFORE authority/WHATWG normalization
  const schemeMatch = str.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  if (!schemeMatch) {
    const err = new Error('URL missing protocol scheme');
    err.status = 400;
    err.code = 'SSRF_INVALID_URL';
    throw err;
  }
  const scheme = schemeMatch[1].toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') {
    const err = new Error(`Protocol "${scheme}:" is blocked by SSRF policy`);
    err.status = 400;
    err.code = 'SSRF_PROTOCOL_BLOCKED';
    throw err;
  }
  // 2. Inspect raw host authority BEFORE WHATWG URL normalizes decimal/hex/octal IPs
  const afterProto = str.slice(scheme.length + 1);
  if (!afterProto.startsWith('//')) {
    const err = new Error('Invalid HTTP URL authority');
    err.status = 400;
    err.code = 'SSRF_INVALID_URL';
    throw err;
  }
  const authorityRaw = afterProto.slice(2).split(/[/?#]/)[0];
  const hostPortRaw = authorityRaw.includes('@') ? authorityRaw.split('@').pop() : authorityRaw;
  const rawHost = hostPortRaw.startsWith('[')
    ? hostPortRaw.slice(0, hostPortRaw.indexOf(']') + 1)
    : hostPortRaw.split(':')[0];

  if (!rawHost) {
    const err = new Error('Empty host in URL');
    err.status = 400;
    err.code = 'SSRF_INVALID_URL';
    throw err;
  }
  const lowerRaw = rawHost.toLowerCase();
  // Detect integer, hex, octal, or shorthand IPv4 obfuscation (e.g. 2130706433, 0x7f000001, 0177.0.0.1, 127.1)
  const isPureNumeric = /^\d+$/.test(lowerRaw);
  const isHexNumeric = /^0x[0-9a-f]+$/.test(lowerRaw);
  const hasOctalOrHexOctet = /^[0-9a-fx.]+$/.test(lowerRaw) && lowerRaw.includes('.') && (
    lowerRaw.split('.').length < 4 ||
    lowerRaw.split('.').some((seg) => /^0[0-7]+$/.test(seg) || /^0x[0-9a-f]+$/.test(seg))
  );
  if (isPureNumeric || isHexNumeric || hasOctalOrHexOctet) {
    const err = new Error(`Obfuscated IP host "${rawHost}" blocked by SSRF policy`);
    err.status = 400;
    err.code = 'SSRF_OBFUSCATED_IP_BLOCKED';
    throw err;
  }

  let parsed;
  try {
    parsed = new URL(str);
  } catch {
    const err = new Error('Malformed outbound URL');
    err.status = 400;
    err.code = 'SSRF_INVALID_URL';
    throw err;
  }

  const host = parsed.hostname.toLowerCase();
  const bareHost = host.replace(/^\[|\]$/g, '');

  if (allowLocalhost && (bareHost === '127.0.0.1' || bareHost === 'localhost' || bareHost === '::1')) {
    return parsed.toString();
  }

  if (
    bareHost === 'localhost' ||
    bareHost.endsWith('.localhost') ||
    bareHost.endsWith('.local') ||
    bareHost.endsWith('.internal') ||
    bareHost === 'metadata.google.internal'
  ) {
    const err = new Error(`Internal host "${bareHost}" blocked by SSRF policy`);
    err.status = 400;
    err.code = 'SSRF_PRIVATE_HOST_BLOCKED';
    throw err;
  }

  const ipVersion = net.isIP(bareHost);
  if (ipVersion === 4 && isPrivateOrReservedIpv4(bareHost)) {
    const err = new Error(`Private/reserved IPv4 "${bareHost}" blocked by SSRF policy`);
    err.status = 400;
    err.code = 'SSRF_PRIVATE_IP_BLOCKED';
    throw err;
  }
  if (ipVersion === 6 && isPrivateOrReservedIpv6(bareHost)) {
    const err = new Error(`Private/reserved IPv6 "${bareHost}" blocked by SSRF policy`);
    err.status = 400;
    err.code = 'SSRF_PRIVATE_IP_BLOCKED';
    throw err;
  }

  return parsed.toString();
}

// --- Tamper-Evident SHA-256 Audit Chain ---
function appendAudit(state, actor, action, targetId, details = {}) {
  if (!Array.isArray(state.auditLog)) state.auditLog = [];
  const prevHash = state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1].hash : '0'.repeat(64);
  const entry = {
    seq: state.auditLog.length + 1,
    id: randomId('aud'),
    timestamp: new Date().toISOString(),
    actorId: typeof actor === 'object' ? (actor.id || actor.name || 'system') : String(actor || 'system'),
    actorRole: typeof actor === 'object' ? (actor.role || 'SYSTEM') : 'SYSTEM',
    action,
    targetId: targetId || null,
    details,
    prevHash,
  };
  entry.hash = sha256Hex({
    seq: entry.seq,
    id: entry.id,
    timestamp: entry.timestamp,
    actorId: entry.actorId,
    actorRole: entry.actorRole,
    action: entry.action,
    targetId: entry.targetId,
    details: entry.details,
    prevHash: entry.prevHash,
  });
  state.auditLog.push(entry);
  return entry;
}

function verifyAuditChain(auditLog = []) {
  let prev = '0'.repeat(64);
  for (let i = 0; i < auditLog.length; i += 1) {
    const e = auditLog[i];
    if (e.prevHash !== prev) {
      return { valid: false, brokenAtSeq: e.seq, reason: 'PREV_HASH_MISMATCH' };
    }
    const recomputed = sha256Hex({
      seq: e.seq,
      id: e.id,
      timestamp: e.timestamp,
      actorId: e.actorId,
      actorRole: e.actorRole,
      action: e.action,
      targetId: e.targetId,
      details: e.details,
      prevHash: e.prevHash,
    });
    if (e.hash !== recomputed) {
      return { valid: false, brokenAtSeq: e.seq, reason: 'ENTRY_HASH_MISMATCH' };
    }
    prev = e.hash;
  }
  return { valid: true, count: auditLog.length, headHash: prev };
}

// --- RBAC Permissions Matrix (6 Roles + Country Scope Isolation) ---
const ROLE_PERMISSIONS = {
  ADMIN: new Set(['*']),
  CONTROLLER: new Set([
    'read:all', 'write:payouts', 'certify:payout', 'certify:1099', 'approve:waiver',
    'write:tax', 'read:vault', 'write:vault', 'read:audit', 'write:radar', 'write:portal',
    'read:exports', 'resolve:dispute',
  ]),
  LEGAL_COUNSEL: new Set([
    'read:all', 'write:misclass', 'certify:misclass', 'approve:waiver', 'write:contractors',
    'read:vault', 'write:vault', 'read:audit', 'read:exports', 'write:portal',
  ]),
  PEOPLE_OPS: new Set([
    'read:all', 'write:contractors', 'write:misclass', 'write:tax', 'write:invoices',
    'write:payouts', 'write:vault', 'read:vault', 'write:portal', 'read:exports',
  ]),
  COUNTRY_MANAGER: new Set([
    'read:scoped', 'write:contractors', 'write:invoices', 'read:vault', 'write:vault',
    'read:exports',
  ]),
  AUDITOR: new Set([
    'read:all', 'read:audit', 'read:exports', 'read:vault_meta',
  ]),
};

function hasPermission(actor, perm) {
  if (!actor || !actor.role) return false;
  const set = ROLE_PERMISSIONS[actor.role];
  if (!set) return false;
  return set.has('*') || set.has(perm);
}

function canAccessContractor(actor, contractor) {
  if (!actor || !contractor) return false;
  if (!actor.scopedCountries || actor.scopedCountries.length === 0) return true;
  return actor.scopedCountries.includes(String(contractor.country || '').toUpperCase());
}

// --- XSS & CSV Formula Sanitization ---
function escapeHtml(str) {
  return String(str === null || str === undefined ? '' : str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sanitizeCsvCell(val) {
  const s = String(val === null || val === undefined ? '' : val);
  const trimmedStart = s.replace(/^[\t\r\n ]+/, '');
  const safe = /^[=+\-@]/.test(trimmedStart) ? `'${s}` : s;
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

function buildUtf8BomCsvBuffer(headers, rows) {
  const lines = [headers.map(sanitizeCsvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(sanitizeCsvCell).join(','));
  }
  return Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(lines.join('\r\n') + '\r\n', 'utf8')]);
}

function securityHeaders(extra = {}) {
  return {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
    ...extra,
  };
}

module.exports = {
  CERT_PREFIXES,
  FX_MICRO_USD_RATES,
  b64urlEncode,
  b64urlDecode,
  canonicalJson,
  sha256Hex,
  randomId,
  timingSafeStrEq,
  toBigIntCents,
  mulBpsBigInt,
  convertToUsdCents,
  formatUsdCents,
  generateEd25519KeyRecord,
  ensureSigningKeys,
  getActiveSigningKey,
  rotateSigningKeys,
  getPublicJwks,
  signCertificate,
  verifyCertificateToken,
  hashPin,
  verifyPin,
  ensurePortalSecret,
  signPortalToken,
  verifyPortalToken,
  assertNoPrototypePollution,
  validateOutboundUrl,
  appendAudit,
  verifyAuditChain,
  hasPermission,
  canAccessContractor,
  escapeHtml,
  sanitizeCsvCell,
  buildUtf8BomCsvBuffer,
  securityHeaders,
};
