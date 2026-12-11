'use strict';

const crypto = require('node:crypto');
const net = require('node:net');

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const ROLE_PERMISSIONS = {
  ADMIN: new Set(['*']),
  ACCOUNTABLE_EXECUTIVE: new Set([
    'overview:read',
    'sites:read',
    'sites:write',
    'sites:certify',
    'controls:read',
    'controls:write',
    'fleets:read',
    'fleets:write',
    'fleets:approve',
    'telemetry:read',
    'telemetry:write',
    'telemetry:approve',
    'audits:read',
    'audits:write',
    'audits:approve',
    'incidents:read',
    'incidents:write',
    'incidents:close',
    'vendors:read',
    'vendors:write',
    'vendors:approve',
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
  RESPONSIBLE_TAILINGS_ENGINEER: new Set([
    'overview:read',
    'sites:read',
    'sites:write',
    'sites:certify',
    'controls:read',
    'controls:write',
    'fleets:read',
    'fleets:write',
    'fleets:approve',
    'telemetry:read',
    'telemetry:write',
    'telemetry:approve',
    'audits:read',
    'audits:write',
    'audits:approve',
    'incidents:read',
    'incidents:write',
    'incidents:close',
    'vendors:read',
    'vendors:write',
    'vendors:approve',
    'waivers:read',
    'waivers:write',
    'waivers:approve',
    'governance:freeze',
    'radar:run',
    'vault:read',
    'vault:write',
    'vault:decrypt',
    'portal:admin',
    'exports:read',
    'audit:read',
  ]),
  OT_FLEET_SECURITY_LEAD: new Set([
    'overview:read',
    'sites:read',
    'sites:write',
    'controls:read',
    'controls:write',
    'fleets:read',
    'fleets:write',
    'fleets:approve',
    'telemetry:read',
    'telemetry:write',
    'audits:read',
    'audits:write',
    'incidents:read',
    'incidents:write',
    'vendors:read',
    'vendors:write',
    'waivers:read',
    'waivers:write',
    'vault:read',
    'vault:write',
    'exports:read',
    'audit:read',
  ]),
  MINE_SITE_ENGINEER: new Set([
    'overview:read',
    'sites:read',
    'sites:write',
    'controls:read',
    'controls:write',
    'fleets:read',
    'fleets:write',
    'telemetry:read',
    'telemetry:write',
    'audits:read',
    'audits:write',
    'incidents:read',
    'incidents:write',
    'vendors:read',
    'vendors:write',
    'waivers:read',
    'vault:read',
    'vault:write',
    'exports:read',
    'audit:read',
  ]),
  AUDITOR: new Set([
    'overview:read',
    'sites:read',
    'controls:read',
    'fleets:read',
    'telemetry:read',
    'audits:read',
    'incidents:read',
    'vendors:read',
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

function canonicalize(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalize(v)).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`).join(',')}}`;
}

function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input)).digest('hex');
}

function base64UrlEncode(buf) {
  return Buffer.from(buf).toString('base64url');
}

function base64UrlDecode(str) {
  return Buffer.from(String(str), 'base64url');
}

function randomId(prefix) {
  return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

function hashSecretPin(pin, saltHex) {
  const salt = saltHex || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(pin), salt, 32).toString('hex');
  return `${salt}:${derived}`;
}

function verifySecretPin(pin, stored) {
  if (!pin || !stored || !String(stored).includes(':')) return false;
  const [salt, expectedHex] = String(stored).split(':');
  if (!salt || !expectedHex) return false;
  const actual = crypto.scryptSync(String(pin), salt, 32);
  const expected = Buffer.from(expectedHex, 'hex');
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

function generateSigningKeyRecord(kidPrefix = 'minesec_ed25519') {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const kid = `${kidPrefix}_${crypto.randomBytes(4).toString('hex')}`;
  const publicJwk = publicKey.export({ format: 'jwk' });
  return {
    kid,
    alg: 'EdDSA',
    crv: 'Ed25519',
    kty: 'OKP',
    use: 'sig',
    x: publicJwk.x,
    publicPem: publicKey.export({ format: 'pem', type: 'spki' }),
    privatePem: privateKey.export({ format: 'pem', type: 'pkcs8' }),
    status: 'ACTIVE',
    createdAt: new Date().toISOString(),
  };
}

function ensureSigningKeys(state) {
  if (!state.signingKeys || !Array.isArray(state.signingKeys) || state.signingKeys.length === 0) {
    state.signingKeys = [generateSigningKeyRecord()];
  }
  const active = state.signingKeys.find((k) => k.status === 'ACTIVE');
  if (!active) {
    const rec = generateSigningKeyRecord();
    state.signingKeys.unshift(rec);
    return rec;
  }
  return active;
}

function rotateSigningKey(state, actor) {
  ensureSigningKeys(state);
  const now = new Date().toISOString();
  for (const key of state.signingKeys) {
    if (key.status === 'ACTIVE') {
      key.status = 'PREVIOUS';
      key.rotatedAt = now;
    } else if (key.status === 'PREVIOUS') {
      key.status = 'RETIRED';
    }
  }
  const next = generateSigningKeyRecord();
  next.rotatedBy = actor ? actor.id : 'system';
  state.signingKeys.unshift(next);
  state.signingKeys = state.signingKeys.slice(0, 4);
  return next;
}

function exportJwks(state) {
  ensureSigningKeys(state);
  return {
    keys: state.signingKeys
      .filter((k) => k.status === 'ACTIVE' || k.status === 'PREVIOUS')
      .map((k) => ({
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

function issueSignedCertificate(state, prefix, payload) {
  const activeKey = ensureSigningKeys(state);
  const header = { alg: 'EdDSA', kid: activeKey.kid, typ: prefix };
  const body = {
    ...payload,
    certType: prefix,
    kid: activeKey.kid,
    issuedAt: payload.issuedAt || new Date().toISOString(),
    jti: payload.jti || randomId(prefix.toLowerCase()),
  };
  const hEnc = base64UrlEncode(canonicalize(header));
  const pEnc = base64UrlEncode(canonicalize(body));
  const signingInput = `${prefix}.${hEnc}.${pEnc}`;
  const sig = crypto.sign(null, Buffer.from(signingInput, 'utf8'), activeKey.privatePem);
  const token = `${signingInput}.${base64UrlEncode(sig)}`;
  return {
    token,
    certType: prefix,
    kid: activeKey.kid,
    jti: body.jti,
    issuedAt: body.issuedAt,
    payload: body,
  };
}

function verifySignedCertificate(token, jwksOrKeys, expectedPrefix) {
  try {
    if (!token || typeof token !== 'string') {
      return { valid: false, reason: 'MISSING_TOKEN' };
    }
    const parts = token.trim().split('.');
    if (parts.length !== 4) {
      return { valid: false, reason: 'MALFORMED_TOKEN' };
    }
    const [prefix, hEnc, pEnc, sEnc] = parts;
    if (expectedPrefix && prefix !== expectedPrefix) {
      return { valid: false, reason: `UNEXPECTED_PREFIX_${prefix}` };
    }
    const header = JSON.parse(base64UrlDecode(hEnc).toString('utf8'));
    const payload = JSON.parse(base64UrlDecode(pEnc).toString('utf8'));
    const sigBuf = base64UrlDecode(sEnc);

    const keyList = Array.isArray(jwksOrKeys)
      ? jwksOrKeys
      : jwksOrKeys && Array.isArray(jwksOrKeys.keys)
        ? jwksOrKeys.keys
        : [];
    const matchingKey = keyList.find((k) => k.kid === header.kid);
    if (!matchingKey) {
      return { valid: false, reason: 'UNKNOWN_KID', kid: header.kid };
    }

    let pubKeyObj;
    if (matchingKey.publicPem) {
      pubKeyObj = crypto.createPublicKey(matchingKey.publicPem);
    } else if (matchingKey.x) {
      pubKeyObj = crypto.createPublicKey({
        key: { kty: 'OKP', crv: 'Ed25519', x: matchingKey.x },
        format: 'jwk',
      });
    } else {
      return { valid: false, reason: 'INVALID_PUBLIC_KEY' };
    }

    const signingInput = `${prefix}.${hEnc}.${pEnc}`;
    const verified = crypto.verify(null, Buffer.from(signingInput, 'utf8'), pubKeyObj, sigBuf);
    if (!verified) {
      return { valid: false, reason: 'SIGNATURE_MISMATCH', kid: header.kid };
    }
    if (payload.expiresAt && Date.parse(payload.expiresAt) < Date.now()) {
      return { valid: false, reason: 'CERTIFICATE_EXPIRED', payload, header };
    }
    return { valid: true, prefix, header, payload, kid: header.kid };
  } catch (err) {
    return { valid: false, reason: `VERIFY_ERROR:${err.message}` };
  }
}

function signHmacToken(prefix, payload, secret) {
  const pEnc = base64UrlEncode(canonicalize(payload));
  const mac = crypto
    .createHmac('sha256', String(secret))
    .update(`${prefix}.${pEnc}`)
    .digest('base64url');
  return `${prefix}.${pEnc}.${mac}`;
}

function verifyHmacToken(token, secret, expectedPrefix) {
  if (!token || typeof token !== 'string') return { valid: false, reason: 'MISSING_TOKEN' };
  const parts = token.trim().split('.');
  if (parts.length !== 3) return { valid: false, reason: 'MALFORMED_TOKEN' };
  const [prefix, pEnc, mac] = parts;
  if (expectedPrefix && prefix !== expectedPrefix) {
    return { valid: false, reason: 'PREFIX_MISMATCH' };
  }
  const expected = crypto
    .createHmac('sha256', String(secret))
    .update(`${prefix}.${pEnc}`)
    .digest('base64url');
  const actualBuf = Buffer.from(mac, 'utf8');
  const expBuf = Buffer.from(expected, 'utf8');
  if (actualBuf.length !== expBuf.length || !crypto.timingSafeEqual(actualBuf, expBuf)) {
    return { valid: false, reason: 'INVALID_SIGNATURE' };
  }
  const payload = JSON.parse(base64UrlDecode(pEnc).toString('utf8'));
  if (payload.exp && Number(payload.exp) < Date.now()) {
    return { valid: false, reason: 'TOKEN_EXPIRED', payload };
  }
  return { valid: true, prefix, payload };
}

function hasPermission(actor, permission) {
  if (!actor || !actor.role) return false;
  const set = ROLE_PERMISSIONS[actor.role];
  if (!set) return false;
  return set.has('*') || set.has(permission);
}

function assertPermission(actor, permission) {
  if (!hasPermission(actor, permission)) {
    const err = new Error(`Role "${actor ? actor.role : 'ANONYMOUS'}" lacks permission "${permission}"`);
    err.status = 403;
    err.code = 'FORBIDDEN_ROLE';
    throw err;
  }
}

function assertRegionAccess(actor, resourceRegion) {
  if (!actor) {
    const err = new Error('Unauthorized');
    err.status = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  const scope = String(actor.regionScope || 'ALL').toUpperCase();
  const target = String(resourceRegion || 'ALL').toUpperCase();
  if (scope !== 'ALL' && target !== 'ALL' && scope !== target) {
    const err = new Error(`Region scope "${scope}" cannot access "${target}" mine site`);
    err.status = 403;
    err.code = 'REGION_SCOPE_VIOLATION';
    throw err;
  }
}

function assertDualControlAndEsig(actor, creatorId, esigPin, actionLabel = 'approval') {
  if (!actor) {
    const err = new Error('Authentication required');
    err.status = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  if (creatorId && String(creatorId) === String(actor.id)) {
    const err = new Error(`Segregation of Duties violation: creator "${creatorId}" cannot self-approve ${actionLabel}`);
    err.status = 409;
    err.code = 'SOD_VIOLATION';
    throw err;
  }
  if (!esigPin || !verifySecretPin(esigPin, actor.esigPinHash)) {
    const err = new Error(`Valid 2FA e-signature PIN is required for ${actionLabel}`);
    err.status = 401;
    err.code = 'ESIG_REQUIRED';
    throw err;
  }
}

function appendAudit(state, actor, action, resourceType, resourceId, details = {}, region = 'ALL') {
  if (!Array.isArray(state.auditLog)) state.auditLog = [];
  const prev = state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1] : null;
  const prevHash = prev ? prev.hash : '0'.repeat(64);
  const seq = state.auditLog.length + 1;
  const entryCore = {
    seq,
    ts: new Date().toISOString(),
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    action,
    resourceType,
    resourceId,
    region,
    details,
    prevHash,
  };
  const hash = sha256Hex(canonicalize(entryCore));
  const entry = { ...entryCore, hash };
  state.auditLog.push(entry);
  return entry;
}

function verifyAuditChain(auditLog) {
  if (!Array.isArray(auditLog)) {
    return { valid: false, count: 0, brokenAt: 0, reason: 'AUDIT_LOG_NOT_ARRAY' };
  }
  let expectedPrev = '0'.repeat(64);
  for (let i = 0; i < auditLog.length; i++) {
    const item = auditLog[i];
    if (item.prevHash !== expectedPrev) {
      return { valid: false, count: auditLog.length, brokenAt: i, reason: 'PREV_HASH_MISMATCH' };
    }
    const { hash, ...core } = item;
    const recomputed = sha256Hex(canonicalize(core));
    if (recomputed !== hash) {
      return { valid: false, count: auditLog.length, brokenAt: i, reason: 'ENTRY_HASH_MISMATCH' };
    }
    expectedPrev = hash;
  }
  return {
    valid: true,
    count: auditLog.length,
    headHash: auditLog.length > 0 ? auditLog[auditLog.length - 1].hash : '0'.repeat(64),
  };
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
  const lower = ip.toLowerCase();
  if (lower === '::1' || lower === '::' || lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) {
    return true;
  }
  if (lower.startsWith('::ffff:')) {
    const mapped = lower.slice(7);
    if (net.isIPv4(mapped)) return isPrivateOrReservedIpv4(mapped);
  }
  return false;
}

function extractRawAuthorityHost(urlStr) {
  const match = String(urlStr).trim().match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]+)/);
  if (!match) return null;
  let authority = match[1];
  const atIdx = authority.lastIndexOf('@');
  if (atIdx !== -1) authority = authority.slice(atIdx + 1);
  if (authority.startsWith('[')) {
    const closeIdx = authority.indexOf(']');
    if (closeIdx === -1) return null;
    return authority.slice(1, closeIdx);
  }
  const colonIdx = authority.indexOf(':');
  return colonIdx === -1 ? authority : authority.slice(0, colonIdx);
}

function isObfuscatedNumericHost(rawHost) {
  if (!rawHost) return true;
  const h = rawHost.trim().toLowerCase();
  // Pure integer decimal IP (e.g. 2130706433) or hex IP (0x7f000001) or octal (0177.0.0.1)
  if (/^\d+$/.test(h)) return true;
  if (/^0x[0-9a-f]+$/i.test(h)) return true;
  const labels = h.split('.');
  if (labels.length > 1 && labels.every((lbl) => /^(0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(lbl))) {
    // Allow standard dotted-quad decimal without leading zeros only
    if (labels.length !== 4) return true;
    for (const lbl of labels) {
      if (/^0x/i.test(lbl)) return true;
      if (lbl.length > 1 && lbl.startsWith('0')) return true;
    }
  }
  return false;
}

function validateWebhookUrl(urlStr, options = {}) {
  const allowLoopback = Boolean(options.allowLoopback);
  if (!urlStr || typeof urlStr !== 'string') {
    const err = new Error('Webhook URL is required');
    err.status = 400;
    err.code = 'INVALID_WEBHOOK_URL';
    throw err;
  }
  const trimmed = urlStr.trim();
  const rawHost = extractRawAuthorityHost(trimmed);
  if (!rawHost || isObfuscatedNumericHost(rawHost)) {
    const err = new Error('SSRF guard blocked obfuscated or numeric-encoded webhook host');
    err.status = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    const err = new Error('Malformed webhook URL');
    err.status = 400;
    err.code = 'INVALID_WEBHOOK_URL';
    throw err;
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    const err = new Error(`Unsupported webhook protocol "${parsed.protocol}"`);
    err.status = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }
  if (parsed.username || parsed.password) {
    const err = new Error('Embedded credentials in webhook URL are forbidden');
    err.status = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const isExplicitLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1';
  if (isExplicitLoopback) {
    if (!allowLoopback) {
      const err = new Error('SSRF guard blocked loopback webhook target');
      err.status = 400;
      err.code = 'SSRF_BLOCKED';
      throw err;
    }
    return parsed.toString();
  }

  if (host.endsWith('.local') || host.endsWith('.internal') || host === 'metadata.google.internal') {
    const err = new Error('SSRF guard blocked internal hostname');
    err.status = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }

  if (net.isIPv4(host) && isPrivateOrReservedIpv4(host)) {
    const err = new Error('SSRF guard blocked private/reserved IPv4 address');
    err.status = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }
  if (net.isIPv6(host) && isPrivateOrReservedIpv6(host)) {
    const err = new Error('SSRF guard blocked private/reserved IPv6 address');
    err.status = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }
  return parsed.toString();
}

function signWebhookPayload(secret, timestampSec, bodyString) {
  const sig = crypto
    .createHmac('sha256', String(secret))
    .update(`${timestampSec}.${bodyString}`)
    .digest('hex');
  return `t=${timestampSec},v1=${sig}`;
}

function verifyWebhookSignature(headerValue, bodyString, secrets, toleranceSec = 300) {
  if (!headerValue || typeof headerValue !== 'string') {
    return { valid: false, reason: 'MISSING_SIGNATURE_HEADER' };
  }
  const parts = Object.fromEntries(
    headerValue
      .split(',')
      .map((kv) => kv.trim().split('='))
      .filter((pair) => pair.length === 2)
  );
  const ts = Number(parts.t);
  const v1 = parts.v1;
  if (!Number.isFinite(ts) || !v1) {
    return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > toleranceSec) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const secretList = Array.isArray(secrets) ? secrets.filter(Boolean) : [secrets].filter(Boolean);
  for (const secret of secretList) {
    const expected = crypto
      .createHmac('sha256', String(secret))
      .update(`${ts}.${bodyString}`)
      .digest('hex');
    const a = Buffer.from(v1, 'utf8');
    const b = Buffer.from(expected, 'utf8');
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
      return { valid: true, timestamp: ts };
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

function sanitizeCsvCell(val) {
  const str = val === null || val === undefined ? '' : String(val);
  const neutralized = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  if (/[",\r\n]/.test(neutralized)) {
    return `"${neutralized.replace(/"/g, '""')}"`;
  }
  return neutralized;
}

function escapeHtml(val) {
  return String(val === null || val === undefined ? '' : val)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

module.exports = {
  ROLE_PERMISSIONS,
  assertNoPrototypePollution,
  canonicalize,
  sha256Hex,
  base64UrlEncode,
  base64UrlDecode,
  randomId,
  hashSecretPin,
  verifySecretPin,
  generateSigningKeyRecord,
  ensureSigningKeys,
  rotateSigningKey,
  exportJwks,
  issueSignedCertificate,
  verifySignedCertificate,
  signHmacToken,
  verifyHmacToken,
  hasPermission,
  assertPermission,
  assertRegionAccess,
  assertDualControlAndEsig,
  appendAudit,
  verifyAuditChain,
  validateWebhookUrl,
  signWebhookPayload,
  verifyWebhookSignature,
  sanitizeCsvCell,
  escapeHtml,
};
