'use strict';

const crypto = require('node:crypto');

function stableStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableStringify(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  const parts = [];
  for (const k of keys) {
    if (value[k] === undefined) continue;
    parts.push(`${JSON.stringify(k)}:${stableStringify(value[k])}`);
  }
  return `{${parts.join(',')}}`;
}

function sha256Hex(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function randomId(prefix, bytes = 8) {
  return `${prefix}_${crypto.randomBytes(bytes).toString('hex')}`;
}

function actorLabel(actor) {
  if (!actor) return 'system';
  if (typeof actor === 'string') return actor;
  return String(actor.id || actor.name || actor.role || 'unknown');
}

function generateEd25519KeyPair(kidPrefix = 'cbk') {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const kid = `${kidPrefix}_${crypto.randomBytes(4).toString('hex')}`;
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const jwk = publicKey.export({ format: 'jwk' });
  return {
    kid,
    createdAt: new Date().toISOString(),
    status: 'active',
    publicKeyPem,
    privateKeyPem,
    jwk: { ...jwk, kid, alg: 'EdDSA', use: 'sig' },
  };
}

function ensureSigningKeys(state) {
  if (!Array.isArray(state.signingKeys) || state.signingKeys.length === 0) {
    state.signingKeys = [generateEd25519KeyPair('cbk')];
  }
  let active = state.signingKeys.find((k) => k.status === 'active');
  if (!active) {
    active = generateEd25519KeyPair('cbk');
    state.signingKeys.unshift(active);
  }
  return active;
}

function rotateSigningKeys(state) {
  ensureSigningKeys(state);
  const rotatedAt = new Date().toISOString();
  for (const k of state.signingKeys) {
    if (k.status === 'active') {
      k.status = 'previous';
      k.retiredAt = rotatedAt;
    }
  }
  const next = generateEd25519KeyPair('cbk');
  state.signingKeys.unshift(next);
  if (state.signingKeys.length > 4) {
    state.signingKeys = state.signingKeys.slice(0, 4);
  }
  return next;
}

function getJwks(state) {
  ensureSigningKeys(state);
  return {
    keys: state.signingKeys.map((k) => ({
      ...k.jwk,
      kid: k.kid,
      status: k.status,
      createdAt: k.createdAt,
    })),
  };
}

function signCertificate(state, versionPrefix, payload) {
  const activeKey = ensureSigningKeys(state);
  const issuedAt = new Date().toISOString();
  const certId = `${versionPrefix}_${crypto.randomBytes(6).toString('hex')}`;
  const canonical = stableStringify(payload);
  const payloadSha256 = sha256Hex(canonical);
  const signingInput = `${versionPrefix}.${certId}.${payloadSha256}.${issuedAt}`;
  const privateKeyObj = crypto.createPrivateKey(activeKey.privateKeyPem);
  const signature = crypto
    .sign(null, Buffer.from(signingInput, 'utf8'), privateKeyObj)
    .toString('base64url');
  const cert = {
    version: versionPrefix,
    certId,
    kid: activeKey.kid,
    issuedAt,
    payloadSha256,
    payload,
    signature,
  };
  if (Array.isArray(state.certificates)) {
    state.certificates.push(cert);
  }
  return cert;
}

function verifyCertificateWithJwks(cert, jwks) {
  if (!cert || typeof cert !== 'object') {
    return { valid: false, reason: 'INVALID_CERTIFICATE_OBJECT' };
  }
  const { version, certId, kid, issuedAt, payloadSha256, payload, signature } = cert;
  if (!version || !certId || !kid || !issuedAt || !payloadSha256 || !signature || !payload) {
    return { valid: false, reason: 'MISSING_CERTIFICATE_FIELDS' };
  }
  const keys = Array.isArray(jwks && jwks.keys) ? jwks.keys : [];
  const jwk = keys.find((k) => k.kid === kid);
  if (!jwk) {
    return { valid: false, reason: 'SIGNING_KEY_NOT_FOUND', kid };
  }
  const recomputed = sha256Hex(stableStringify(payload));
  if (recomputed !== payloadSha256) {
    return { valid: false, reason: 'PAYLOAD_HASH_MISMATCH', kid, certId };
  }
  try {
    const pubKeyObj = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    const signingInput = `${version}.${certId}.${payloadSha256}.${issuedAt}`;
    const ok = crypto.verify(
      null,
      Buffer.from(signingInput, 'utf8'),
      pubKeyObj,
      Buffer.from(signature, 'base64url')
    );
    if (!ok) {
      return { valid: false, reason: 'INVALID_ED25519_SIGNATURE', kid, certId };
    }
    return { valid: true, kid, certId, version, payloadSha256 };
  } catch (err) {
    return { valid: false, reason: `VERIFY_ERROR:${err.message}`, kid, certId };
  }
}

function hashPin(pin) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(pin), salt, 32).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifyPin(pin, storedHash) {
  if (!storedHash || typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, expectedHex] = parts;
  const derived = crypto.scryptSync(String(pin), salt, 32);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function ensurePortalSecret(state) {
  if (!state.portalHmacSecret) {
    state.portalHmacSecret = crypto.randomBytes(32).toString('hex');
  }
  return state.portalHmacSecret;
}

function signPortalToken(state, payload, ttlSeconds = 3600) {
  const secret = ensurePortalSecret(state);
  const nowSec = Math.floor(Date.now() / 1000);
  const jti = randomId('jti', 8);
  const body = {
    ...payload,
    jti,
    iat: nowSec,
    exp: nowSec + ttlSeconds,
  };
  const encoded = Buffer.from(stableStringify(body), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', secret)
    .update(`CBAP1.${encoded}`)
    .digest('base64url');
  return {
    token: `CBAP1.${encoded}.${sig}`,
    jti,
    expiresAt: new Date((nowSec + ttlSeconds) * 1000).toISOString(),
  };
}

function verifyPortalToken(state, token) {
  if (!token || typeof token !== 'string') {
    return { ok: false, code: 'TOKEN_MISSING', status: 401 };
  }
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'CBAP1') {
    return { ok: false, code: 'TOKEN_MALFORMED', status: 401 };
  }
  const secret = ensurePortalSecret(state);
  const [, encoded, sig] = parts;
  const expected = crypto
    .createHmac('sha256', secret)
    .update(`CBAP1.${encoded}`)
    .digest('base64url');
  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { ok: false, code: 'TOKEN_INVALID_SIGNATURE', status: 401 };
  }
  let payload;
  try {
    payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  } catch {
    return { ok: false, code: 'TOKEN_INVALID_JSON', status: 401 };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (!payload.exp || nowSec >= payload.exp) {
    return { ok: false, code: 'TOKEN_EXPIRED', status: 401 };
  }
  if (state.revokedJtis && state.revokedJtis[payload.jti]) {
    return { ok: false, code: 'TOKEN_REVOKED', status: 401 };
  }
  return { ok: true, payload };
}

function decodeIpv4MappedIpv6(host) {
  const clean = host.toLowerCase().replace(/^\[|\]$/g, '');
  const dottedMatch = clean.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (dottedMatch) return dottedMatch[1];
  const hexMatch = clean.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hexMatch) {
    const hi = parseInt(hexMatch[1], 16);
    const lo = parseInt(hexMatch[2], 16);
    return `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
  }
  return null;
}

function isPrivateOrReservedIpv4(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  const nums = parts.map((p) => Number(p));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = nums;
  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function validateOutboundUrl(rawUrl, options = {}) {
  const allowLoopback = Boolean(options.allowLoopback);
  if (!rawUrl || typeof rawUrl !== 'string') {
    return { ok: false, code: 'SSRF_INVALID_URL', reason: 'URL must be a non-empty string.' };
  }
  const trimmed = rawUrl.trim();
  const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  if (!schemeMatch) {
    return { ok: false, code: 'SSRF_INVALID_URL', reason: 'URL missing scheme.' };
  }
  const rawScheme = schemeMatch[1].toLowerCase();
  if (rawScheme !== 'http' && rawScheme !== 'https') {
    return { ok: false, code: 'SSRF_PROTOCOL_BLOCKED', reason: `Blocked protocol: ${rawScheme}` };
  }

  const afterScheme = trimmed.slice(rawScheme.length + 1);
  if (!afterScheme.startsWith('//')) {
    return { ok: false, code: 'SSRF_INVALID_URL', reason: 'HTTP(S) URL must include authority.' };
  }
  const rawAuthority = afterScheme.slice(2).split(/[/?#]/)[0];
  if (!rawAuthority) {
    return { ok: false, code: 'SSRF_INVALID_URL', reason: 'Empty host authority.' };
  }
  if (rawAuthority.includes('@')) {
    return { ok: false, code: 'SSRF_CREDENTIALS_BLOCKED', reason: 'Embedded URL credentials are prohibited.' };
  }

  let rawHost = rawAuthority;
  if (rawHost.startsWith('[')) {
    const closeIdx = rawHost.indexOf(']');
    rawHost = closeIdx !== -1 ? rawHost.slice(0, closeIdx + 1) : rawHost;
  } else {
    rawHost = rawHost.split(':')[0];
  }
  const lowerRawHost = rawHost.toLowerCase();

  if (/^\d+$/.test(lowerRawHost) || /^0x[0-9a-f]+$/i.test(lowerRawHost)) {
    return { ok: false, code: 'SSRF_NUMERIC_HOST_BLOCKED', reason: 'Decimal/hex integer hostnames are blocked.' };
  }
  if (/^[0-9a-fx.]+$/i.test(lowerRawHost) && lowerRawHost.includes('.')) {
    const segs = lowerRawHost.split('.');
    if (segs.some((s) => /^0[0-7]+$/.test(s) || /^0x[0-9a-f]+$/i.test(s))) {
      return { ok: false, code: 'SSRF_NUMERIC_HOST_BLOCKED', reason: 'Octal/hex dotted numeric hostnames are blocked.' };
    }
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, code: 'SSRF_INVALID_URL', reason: 'Malformed URL.' };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, code: 'SSRF_CREDENTIALS_BLOCKED', reason: 'URL credentials are prohibited.' };
  }

  const host = parsed.hostname.toLowerCase();
  const bareHost = host.replace(/^\[|\]$/g, '');

  if (bareHost === '169.254.169.254' || bareHost === 'metadata.google.internal' || bareHost === 'metadata.goog') {
    return { ok: false, code: 'SSRF_METADATA_BLOCKED', reason: 'Cloud metadata endpoint is blocked.' };
  }

  const mappedIpv4 = decodeIpv4MappedIpv6(bareHost);
  if (mappedIpv4) {
    if (mappedIpv4 === '169.254.169.254') {
      return { ok: false, code: 'SSRF_METADATA_BLOCKED', reason: 'IPv4-mapped metadata endpoint is blocked.' };
    }
    if (!allowLoopback || !mappedIpv4.startsWith('127.')) {
      if (isPrivateOrReservedIpv4(mappedIpv4)) {
        return { ok: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: `IPv4-mapped private IP blocked: ${mappedIpv4}` };
      }
    }
  }

  const isLoopbackName =
    bareHost === 'localhost' ||
    bareHost.endsWith('.localhost') ||
    bareHost === '::1' ||
    bareHost === '0:0:0:0:0:0:0:1' ||
    bareHost.startsWith('127.');

  if (isLoopbackName) {
    if (!allowLoopback) {
      return { ok: false, code: 'SSRF_LOOPBACK_BLOCKED', reason: 'Loopback destination is blocked.' };
    }
    return { ok: true, url: parsed.toString() };
  }

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(bareHost)) {
    if (isPrivateOrReservedIpv4(bareHost)) {
      return { ok: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: `Private or reserved IPv4 blocked: ${bareHost}` };
    }
  }

  if (bareHost.includes(':')) {
    if (
      bareHost === '::' ||
      bareHost.startsWith('fc') ||
      bareHost.startsWith('fd') ||
      bareHost.startsWith('fe80') ||
      bareHost.startsWith('ff')
    ) {
      return { ok: false, code: 'SSRF_PRIVATE_IP_BLOCKED', reason: `Private/reserved IPv6 blocked: ${bareHost}` };
    }
  }

  if (bareHost.endsWith('.local') || bareHost.endsWith('.internal')) {
    return { ok: false, code: 'SSRF_INTERNAL_HOST_BLOCKED', reason: 'Internal DNS suffix blocked.' };
  }

  return { ok: true, url: parsed.toString() };
}

function assertNoPrototypePollution(obj, pathPrefix = '$') {
  if (!obj || typeof obj !== 'object') return;
  const forbidden = new Set(['__proto__', 'constructor', 'prototype']);
  if (Array.isArray(obj)) {
    for (let i = 0; i < obj.length; i += 1) {
      assertNoPrototypePollution(obj[i], `${pathPrefix}[${i}]`);
    }
    return;
  }
  for (const key of Object.keys(obj)) {
    if (forbidden.has(key)) {
      const err = new Error(`Prototype pollution key rejected at ${pathPrefix}.${key}`);
      err.status = 400;
      err.code = 'PROTOTYPE_POLLUTION_BLOCKED';
      throw err;
    }
    assertNoPrototypePollution(obj[key], `${pathPrefix}.${key}`);
  }
}

function isLuhnValid(digits) {
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function scrubPciPan(text) {
  if (typeof text !== 'string') return text;
  return text.replace(/(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g, (match) => {
    const digits = match.replace(/\D/g, '');
    if (digits.length >= 13 && digits.length <= 19 && isLuhnValid(digits)) {
      return `[REDACTED_PAN_LAST4:${digits.slice(-4)}]`;
    }
    return match;
  });
}

const SECRET_KEY_RE = /(secret|password|pin|token|privateKey|apikey|api_key|kek|dek|authorization|cvv|cvc|pan|cardNumber|card_number)/i;

function scrubSecrets(value, depth = 0) {
  if (depth > 8 || value === null || value === undefined) return value;
  if (typeof value === 'string') {
    const panCleaned = scrubPciPan(value);
    return panCleaned
      .replace(/cb_(adm|rsk|fin|ops|acq|obs)_[A-Za-z0-9_-]{6,}/g, '[REDACTED_API_KEY]')
      .replace(/whsec_[A-Za-z0-9_-]{8,}/g, '[REDACTED_WEBHOOK_SECRET]')
      .replace(/CBAP1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g, '[REDACTED_PORTAL_TOKEN]');
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubSecrets(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (SECRET_KEY_RE.test(k)) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = scrubSecrets(v, depth + 1);
      }
    }
    return out;
  }
  return value;
}

function appendAudit(state, { actor, action, resourceType, resourceId, details = {} }) {
  if (!Array.isArray(state.auditLog)) state.auditLog = [];
  const prev = state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1] : null;
  const prevHash = prev ? prev.hash : 'GENESIS_CHARGEBACKFORGE_V1';
  const entry = {
    seq: state.auditLog.length + 1,
    id: randomId('aud', 6),
    ts: new Date().toISOString(),
    actor: actorLabel(actor),
    action: String(action),
    resourceType: String(resourceType || 'system'),
    resourceId: String(resourceId || '-'),
    details: scrubSecrets(details),
    prevHash,
  };
  entry.hash = sha256Hex(
    stableStringify({
      seq: entry.seq,
      id: entry.id,
      ts: entry.ts,
      actor: entry.actor,
      action: entry.action,
      resourceType: entry.resourceType,
      resourceId: entry.resourceId,
      details: entry.details,
      prevHash: entry.prevHash,
    })
  );
  state.auditLog.push(entry);
  return entry;
}

function verifyAuditChain(state) {
  const entries = Array.isArray(state.auditLog) ? state.auditLog : [];
  let expectedPrev = 'GENESIS_CHARGEBACKFORGE_V1';
  for (let i = 0; i < entries.length; i += 1) {
    const e = entries[i];
    if (e.prevHash !== expectedPrev) {
      return { valid: false, brokenAtSeq: e.seq, reason: 'PREV_HASH_MISMATCH', totalEntries: entries.length };
    }
    const recomputed = sha256Hex(
      stableStringify({
        seq: e.seq,
        id: e.id,
        ts: e.ts,
        actor: e.actor,
        action: e.action,
        resourceType: e.resourceType,
        resourceId: e.resourceId,
        details: e.details,
        prevHash: e.prevHash,
      })
    );
    if (recomputed !== e.hash) {
      return { valid: false, brokenAtSeq: e.seq, reason: 'ENTRY_HASH_MISMATCH', totalEntries: entries.length };
    }
    expectedPrev = e.hash;
  }
  return {
    valid: true,
    totalEntries: entries.length,
    headHash: entries.length > 0 ? entries[entries.length - 1].hash : 'GENESIS_CHARGEBACKFORGE_V1',
  };
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function csvEscape(value) {
  let text = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(text)) {
    text = `'${text}`;
  }
  if (/[",\r\n]/.test(text) || text.startsWith("'")) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

module.exports = {
  stableStringify,
  sha256Hex,
  randomId,
  actorLabel,
  generateEd25519KeyPair,
  ensureSigningKeys,
  rotateSigningKeys,
  getJwks,
  signCertificate,
  verifyCertificateWithJwks,
  hashPin,
  verifyPin,
  ensurePortalSecret,
  signPortalToken,
  verifyPortalToken,
  validateOutboundUrl,
  assertNoPrototypePollution,
  isLuhnValid,
  scrubPciPan,
  scrubSecrets,
  appendAudit,
  verifyAuditChain,
  escapeHtml,
  csvEscape,
};
