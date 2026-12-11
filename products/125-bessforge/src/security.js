'use strict';

const crypto = require('node:crypto');
const dns = require('node:dns');
const net = require('node:net');

const ESIG_MAX_PIN_FAILURES = 5;
const ESIG_LOCKOUT_MS = 15 * 60 * 1000;

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const ROLE_PERMISSIONS = {
  ADMIN: new Set(['*']),
  BESS_SAFETY_DIRECTOR: new Set([
    'overview:read',
    'sites:read',
    'sites:write',
    'sites:certify',
    'controls:read',
    'controls:write',
    'bess_units:read',
    'bess_units:write',
    'bess_units:approve',
    'audits:read',
    'audits:write',
    'audits:approve',
    'firmware_interlocks:read',
    'firmware_interlocks:write',
    'firmware_interlocks:approve',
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
  GRID_OT_OFFICER: new Set([
    'overview:read',
    'sites:read',
    'sites:write',
    'sites:certify',
    'controls:read',
    'controls:write',
    'bess_units:read',
    'bess_units:write',
    'bess_units:approve',
    'audits:read',
    'audits:write',
    'audits:approve',
    'firmware_interlocks:read',
    'firmware_interlocks:write',
    'firmware_interlocks:approve',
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
    'vault:decrypt',
    'portal:admin',
    'exports:read',
    'audit:read',
  ]),
  BMS_COMMISSIONING_ENGINEER: new Set([
    'overview:read',
    'sites:read',
    'sites:write',
    'controls:read',
    'controls:write',
    'bess_units:read',
    'bess_units:write',
    'audits:read',
    'audits:write',
    'firmware_interlocks:read',
    'firmware_interlocks:write',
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
  AHJ_REGIONAL_LIAISON: new Set([
    'overview:read',
    'sites:read',
    'sites:write',
    'controls:read',
    'controls:write',
    'bess_units:read',
    'bess_units:write',
    'audits:read',
    'audits:write',
    'firmware_interlocks:read',
    'firmware_interlocks:write',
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
    'bess_units:read',
    'audits:read',
    'firmware_interlocks:read',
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
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalize(v)).join(',')}]`;
  }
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

function generateSigningKeyRecord(kidPrefix = 'bess_ed25519') {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const kid = `${kidPrefix}_${crypto.randomBytes(4).toString('hex')}`;
  const publicJwk = publicKey.export({ format: 'jwk' });
  const privatePem = privateKey.export({ format: 'pem', type: 'pkcs8' });
  const publicPem = publicKey.export({ format: 'pem', type: 'spki' });
  return {
    kid,
    alg: 'EdDSA',
    crv: 'Ed25519',
    kty: 'OKP',
    use: 'sig',
    x: publicJwk.x,
    publicPem,
    privatePem,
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

function getJwksDocument(state) {
  ensureSigningKeys(state);
  return {
    keys: state.signingKeys
      .filter((k) => k.status === 'ACTIVE' || k.status === 'PREVIOUS')
      .map((k) => ({
        kty: 'OKP',
        crv: 'Ed25519',
        alg: 'EdDSA',
        use: 'sig',
        kid: k.kid,
        x: k.x,
        status: k.status,
      })),
  };
}

function signCertificate(state, prefix, payload) {
  const key = ensureSigningKeys(state);
  const header = { alg: 'EdDSA', typ: prefix, kid: key.kid };
  const h = base64UrlEncode(canonicalize(header));
  const p = base64UrlEncode(canonicalize(payload));
  const signingInput = `${h}.${p}`;
  const sig = crypto.sign(null, Buffer.from(signingInput, 'utf8'), key.privatePem);
  return {
    token: `${prefix}.${signingInput}.${base64UrlEncode(sig)}`,
    kid: key.kid,
    payload,
  };
}

function verifyCertificateWithJwks(token, expectedPrefix, jwks) {
  try {
    if (!token || typeof token !== 'string') return { valid: false, reason: 'EMPTY_TOKEN' };
    const parts = token.split('.');
    if (parts.length !== 4) return { valid: false, reason: 'MALFORMED_TOKEN' };
    const [prefix, hB64, pB64, sB64] = parts;
    if (expectedPrefix && prefix !== expectedPrefix) {
      return { valid: false, reason: `PREFIX_MISMATCH:${prefix}!=${expectedPrefix}` };
    }
    const header = JSON.parse(base64UrlDecode(hB64).toString('utf8'));
    if (!header || header.alg !== 'EdDSA') {
      return { valid: false, reason: `INVALID_ALG:${header && header.alg}` };
    }
    if (!header.typ || header.typ !== prefix) {
      return { valid: false, reason: `TYP_MISMATCH:${header.typ}!=${prefix}` };
    }
    if (expectedPrefix && header.typ !== expectedPrefix) {
      return { valid: false, reason: `TYP_MISMATCH:${header.typ}!=${expectedPrefix}` };
    }
    const payload = JSON.parse(base64UrlDecode(pB64).toString('utf8'));
    const sig = base64UrlDecode(sB64);
    const keys = Array.isArray(jwks) ? jwks : jwks && Array.isArray(jwks.keys) ? jwks.keys : [];
    const jwk = keys.find((k) => k.kid === header.kid);
    if (!jwk) return { valid: false, reason: `UNKNOWN_KID:${header.kid}` };
    const pubKey = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
      format: 'jwk',
    });
    const ok = crypto.verify(null, Buffer.from(`${hB64}.${pB64}`, 'utf8'), pubKey, sig);
    if (!ok) return { valid: false, reason: 'INVALID_SIGNATURE' };
    return { valid: true, prefix, header, payload };
  } catch (err) {
    return { valid: false, reason: err.message };
  }
}

function ensurePortalSecret(state) {
  if (!state.portalSecret) {
    state.portalSecret = crypto.randomBytes(32).toString('hex');
  }
  return state.portalSecret;
}

function signPortalToken(state, payload, ttlSeconds = 3600) {
  const secret = ensurePortalSecret(state);
  const nowSec = Math.floor(Date.now() / 1000);
  const fullPayload = {
    ...payload,
    jti: payload.jti || randomId('jti'),
    iat: nowSec,
    exp: nowSec + ttlSeconds,
  };
  const header = base64UrlEncode(canonicalize({ alg: 'HS256', typ: 'BSXP1' }));
  const body = base64UrlEncode(canonicalize(fullPayload));
  const sig = crypto.createHmac('sha256', secret).update(`${header}.${body}`).digest('base64url');
  return {
    token: `BSXP1.${header}.${body}.${sig}`,
    payload: fullPayload,
  };
}

function verifyPortalToken(state, token) {
  try {
    if (!token || typeof token !== 'string') return { valid: false, reason: 'MISSING_TOKEN' };
    const parts = token.split('.');
    if (parts.length !== 4 || parts[0] !== 'BSXP1') return { valid: false, reason: 'MALFORMED_TOKEN' };
    const [, hB64, pB64, sB64] = parts;
    const secret = ensurePortalSecret(state);
    const expected = crypto.createHmac('sha256', secret).update(`${hB64}.${pB64}`).digest();
    const actual = base64UrlDecode(sB64);
    if (expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) {
      return { valid: false, reason: 'INVALID_SIGNATURE' };
    }
    const header = JSON.parse(base64UrlDecode(hB64).toString('utf8'));
    if (!header || header.alg !== 'HS256' || header.typ !== 'BSXP1') {
      return { valid: false, reason: 'INVALID_TOKEN_HEADER' };
    }
    const payload = JSON.parse(base64UrlDecode(pB64).toString('utf8'));
    if (payload.exp && Math.floor(Date.now() / 1000) > payload.exp) {
      return { valid: false, reason: 'TOKEN_EXPIRED' };
    }
    const revoked = new Set(state.revokedJtis || []);
    if (payload.jti && revoked.has(payload.jti)) {
      return { valid: false, reason: 'TOKEN_REVOKED' };
    }
    const invite = (state.portalInvites || []).find((i) => i.id === payload.inviteId);
    if (!invite || invite.status !== 'ACTIVE') {
      return { valid: false, reason: 'INVITE_REVOKED' };
    }
    if (invite.expiresAt && new Date(invite.expiresAt).getTime() < Date.now()) {
      return { valid: false, reason: 'INVITE_EXPIRED' };
    }
    return { valid: true, payload, invite };
  } catch (err) {
    return { valid: false, reason: err.message };
  }
}

const VALID_ESIG_MEANINGS = new Set([
  'BESS_SITE_NFPA855_CERTIFIED',
  'BESS_UNIT_UL9540A_CLEARED',
  'AHJ_HMA_COMMISSIONING_APPROVED',
  'BMS_INVERTER_OTA_INTERLOCK_APPROVED',
  'BESS_THERMAL_CYBER_INCIDENT_CLOSED',
  'BESS_OEM_EPC_VENDOR_APPROVED',
  'BESS_ALTERNATIVE_WAIVER_APPROVED',
  'BESS_SITE_QUARANTINE_RELEASED',
]);

function verifyActorEsigReauth(actor, esigPin, signatureMeaning, allowedMeanings, onStateChange) {
  if (!actor || !actor.esigPinHash) {
    const err = new Error('Actor does not have a registered BESS Safety / Grid OT Officer electronic signature PIN');
    err.status = 401;
    err.code = 'ESIG_REAUTH_FAILED';
    throw err;
  }
  const now = Date.now();
  if (actor.esigLockedUntil) {
    const lockedUntilMs = new Date(actor.esigLockedUntil).getTime();
    if (Number.isFinite(lockedUntilMs) && lockedUntilMs > now) {
      const retryAfterSeconds = Math.max(1, Math.ceil((lockedUntilMs - now) / 1000));
      const err = new Error(`Electronic signature PIN locked due to repeated failures; retry in ${retryAfterSeconds}s`);
      err.status = 429;
      err.code = 'ESIG_PIN_LOCKED';
      err.retryAfterSeconds = retryAfterSeconds;
      throw err;
    }
    actor.esigFailedAttempts = 0;
    actor.esigLockedUntil = null;
    if (typeof onStateChange === 'function') onStateChange();
  }
  if (!esigPin || !verifySecretPin(esigPin, actor.esigPinHash)) {
    actor.esigFailedAttempts = Number(actor.esigFailedAttempts || 0) + 1;
    if (actor.esigFailedAttempts >= ESIG_MAX_PIN_FAILURES) {
      actor.esigLockedUntil = new Date(now + ESIG_LOCKOUT_MS).toISOString();
      const retryAfterSeconds = Math.ceil(ESIG_LOCKOUT_MS / 1000);
      if (typeof onStateChange === 'function') onStateChange();
      const err = new Error(`Electronic signature PIN locked after ${actor.esigFailedAttempts} failed attempts; retry in ${retryAfterSeconds}s`);
      err.status = 429;
      err.code = 'ESIG_PIN_LOCKED';
      err.retryAfterSeconds = retryAfterSeconds;
      throw err;
    }
    if (typeof onStateChange === 'function') onStateChange();
    const err = new Error('Electronic signature second-factor PIN verification failed');
    err.status = 401;
    err.code = 'ESIG_REAUTH_FAILED';
    throw err;
  }
  if (actor.esigFailedAttempts || actor.esigLockedUntil) {
    actor.esigFailedAttempts = 0;
    actor.esigLockedUntil = null;
    if (typeof onStateChange === 'function') onStateChange();
  }
  const meaning = String(signatureMeaning || '').trim().toUpperCase();
  const validSet = allowedMeanings ? new Set(allowedMeanings) : VALID_ESIG_MEANINGS;
  if (!meaning || !validSet.has(meaning)) {
    const err = new Error(`Invalid electronic signatureMeaning "${meaning}"`);
    err.status = 400;
    err.code = 'INVALID_SIGNATURE_MEANING';
    throw err;
  }
  return {
    printedName: actor.name,
    actorId: actor.id,
    role: actor.role,
    signatureMeaning: meaning,
    signedAt: new Date().toISOString(),
  };
}

function appendAudit(state, entry) {
  if (!Array.isArray(state.auditLog)) state.auditLog = [];
  const prevHash = state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1].hash : 'GENESIS';
  const seq = state.auditLog.length + 1;
  const record = {
    seq,
    ts: entry.ts || new Date().toISOString(),
    action: entry.action,
    actorId: entry.actorId || 'system',
    actorRole: entry.actorRole || 'SYSTEM',
    regionScope: entry.regionScope || 'ALL',
    resourceType: entry.resourceType || 'system',
    resourceId: entry.resourceId || 'global',
    summary: entry.summary || '',
    details: entry.details || {},
    prevHash,
  };
  record.hash = sha256Hex(canonicalize(record));
  state.auditLog.push(record);
  return record;
}

function verifyAuditChain(auditLog) {
  if (!Array.isArray(auditLog)) return { valid: false, brokenAt: 0, count: 0 };
  let expectedPrev = 'GENESIS';
  for (let i = 0; i < auditLog.length; i += 1) {
    const item = auditLog[i];
    if (item.prevHash !== expectedPrev) {
      return { valid: false, brokenAt: item.seq || i + 1, reason: 'PREV_HASH_MISMATCH', count: auditLog.length };
    }
    const copy = { ...item };
    const storedHash = copy.hash;
    delete copy.hash;
    const recomputed = sha256Hex(canonicalize(copy));
    if (recomputed !== storedHash) {
      return { valid: false, brokenAt: item.seq || i + 1, reason: 'HASH_MISMATCH', count: auditLog.length };
    }
    expectedPrev = storedHash;
  }
  return { valid: true, count: auditLog.length, headHash: expectedPrev };
}

function authenticateActor(state, apiKey) {
  if (!apiKey || typeof apiKey !== 'string') return null;
  const keyHash = sha256Hex(apiKey.trim());
  const users = state.apiKeys || [];
  for (const u of users) {
    if (!u.active) continue;
    const a = Buffer.from(u.keyHash, 'hex');
    const b = Buffer.from(keyHash, 'hex');
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
      return u;
    }
  }
  return null;
}

function hasPermission(actor, permission) {
  if (!actor || !actor.role) return false;
  const perms = ROLE_PERMISSIONS[actor.role];
  if (!perms) return false;
  return perms.has('*') || perms.has(permission);
}

function canAccessBessRegion(actor, bessRegion) {
  if (!actor) return false;
  const scope = String(actor.regionScope || 'ALL').toUpperCase();
  if (scope === 'ALL') return true;
  if (!bessRegion || String(bessRegion).toUpperCase() === 'ALL') return true;
  return scope === String(bessRegion).toUpperCase();
}

function parseIpv4Integer(host) {
  if (/^\d+$/.test(host)) {
    const num = Number(host);
    if (Number.isInteger(num) && num >= 0 && num <= 0xffffffff) return num;
  }
  if (/^0x[0-9a-f]+$/i.test(host)) {
    const num = parseInt(host, 16);
    if (Number.isInteger(num) && num >= 0 && num <= 0xffffffff) return num;
  }
  const parts = host.split('.');
  if (parts.length >= 2 && parts.length <= 4) {
    const nums = [];
    for (const p of parts) {
      if (!/^(0x[0-9a-f]+|0[0-7]*|[1-9]\d*)$/i.test(p)) return null;
      const val = /^0x/i.test(p) ? parseInt(p, 16) : p.startsWith('0') && p.length > 1 ? parseInt(p, 8) : parseInt(p, 10);
      if (Number.isNaN(val) || val < 0) return null;
      nums.push(val);
    }
    if (nums.length === 4) {
      if (nums.some((n) => n > 255)) return null;
      return ((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]) >>> 0;
    }
    if (nums.length === 3) {
      if (nums[0] > 255 || nums[1] > 255 || nums[2] > 0xffff) return null;
      return ((nums[0] << 24) | (nums[1] << 16) | nums[2]) >>> 0;
    }
    if (nums.length === 2) {
      if (nums[0] > 255 || nums[1] > 0xffffff) return null;
      return ((nums[0] << 24) | nums[1]) >>> 0;
    }
  }
  return null;
}

function isPrivateIpv4Int(ipInt) {
  const a = (ipInt >>> 24) & 0xff;
  const b = (ipInt >>> 16) & 0xff;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true;
  return false;
}

function parseIpv6Groups(rawHost) {
  let host = String(rawHost || '').replace(/^\[|\]$/g, '').toLowerCase();
  const zoneIdx = host.indexOf('%');
  if (zoneIdx !== -1) host = host.slice(0, zoneIdx);
  if (!host) return null;

  // Handle trailing dotted IPv4 embedded in IPv6 (e.g. ::ffff:127.0.0.1, ::127.0.0.1, 64:ff9b::127.0.0.1)
  const lastColon = host.lastIndexOf(':');
  if (lastColon !== -1 && host.slice(lastColon + 1).includes('.')) {
    const ipInt = parseIpv4Integer(host.slice(lastColon + 1));
    if (ipInt === null) return null;
    const hi = ((ipInt >>> 16) & 0xffff).toString(16);
    const lo = (ipInt & 0xffff).toString(16);
    host = `${host.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const dblParts = host.split('::');
  if (dblParts.length > 2) return null;
  const left = dblParts[0] ? dblParts[0].split(':') : [];
  const right = dblParts.length === 2 && dblParts[1] ? dblParts[1].split(':') : [];

  const totalExplicit = left.length + right.length;
  if (dblParts.length === 1 && totalExplicit !== 8) return null;
  if (dblParts.length === 2 && totalExplicit > 8) return null;

  const missing = dblParts.length === 2 ? 8 - totalExplicit : 0;
  const full = [...left, ...Array(missing).fill('0'), ...right];
  if (full.length !== 8) return null;

  const groups = [];
  for (const part of full) {
    if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
    groups.push(parseInt(part, 16));
  }
  return groups;
}

function isPrivateIpv6(rawHost) {
  const groups = parseIpv6Groups(rawHost);
  if (!groups) return true; // Fail closed on malformed IPv6 literal

  const allZeroPrefix6 = groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0;
  // Unspecified (::) and Loopback (::1), including expanded 0:0:0:0:0:0:0:1
  if (allZeroPrefix6 && groups[5] === 0 && groups[6] === 0 && (groups[7] === 0 || groups[7] === 1)) {
    return true;
  }
  // IPv4-mapped (::ffff:0:0/96) and IPv4-translated (::ffff:0:0:0/96)
  if (allZeroPrefix6 && groups[5] === 0xffff) {
    const ipInt = ((groups[6] << 16) | groups[7]) >>> 0;
    return isPrivateIpv4Int(ipInt);
  }
  if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0xffff && groups[5] === 0) {
    const ipInt = ((groups[6] << 16) | groups[7]) >>> 0;
    return isPrivateIpv4Int(ipInt);
  }
  // IPv4-compatible (::/96 where last 32 bits != 0,1)
  if (allZeroPrefix6 && groups[5] === 0) {
    const ipInt = ((groups[6] << 16) | groups[7]) >>> 0;
    return isPrivateIpv4Int(ipInt);
  }
  // NAT64 well-known prefix (64:ff9b::/96)
  if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0) {
    const ipInt = ((groups[6] << 16) | groups[7]) >>> 0;
    return isPrivateIpv4Int(ipInt);
  }
  // Unique Local (fc00::/7), Link-Local (fe80::/10), Site-Local (fec0::/10), Multicast (ff00::/8)
  if ((groups[0] & 0xfe00) === 0xfc00) return true;
  if ((groups[0] & 0xffc0) === 0xfe80) return true;
  if ((groups[0] & 0xffc0) === 0xfec0) return true;
  if ((groups[0] & 0xff00) === 0xff00) return true;
  // Discard-only (100::/64) & Documentation (2001:db8::/32)
  if (groups[0] === 0x0100 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0) return true;
  if (groups[0] === 0x2001 && groups[1] === 0x0db8) return true;

  return false;
}

function validateWebhookUrl(rawUrl, options = {}) {
  const allowLoopback = Boolean(options.allowLoopback);
  if (!rawUrl || typeof rawUrl !== 'string') {
    const err = new Error('Webhook URL is required');
    err.status = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    const err = new Error('Invalid webhook URL');
    err.status = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    const err = new Error(`Disallowed protocol "${parsed.protocol}"`);
    err.status = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }
  if (parsed.username || parsed.password) {
    const err = new Error('Credentials in webhook URL are forbidden');
    err.status = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }
  const hostname = parsed.hostname.toLowerCase();
  const bare = hostname.replace(/^\[|\]$/g, '');

  const rawAuthMatch = rawUrl.match(/^https?:\/\/([^/?#]+)/i);
  const rawAuth = rawAuthMatch ? rawAuthMatch[1].toLowerCase() : '';
  const rawHostOnly = rawAuth.startsWith('[')
    ? rawAuth.replace(/^(\[[^\]]+\]).*$/, '$1')
    : rawAuth.replace(/:\d+$/, '');

  if (
    allowLoopback &&
    (rawHostOnly === '127.0.0.1' || rawHostOnly === 'localhost' || rawHostOnly === '[::1]') &&
    (bare === '127.0.0.1' || bare === 'localhost' || bare === '::1')
  ) {
    return parsed.toString();
  }

  if (
    bare === 'localhost' ||
    bare.endsWith('.localhost') ||
    bare.endsWith('.local') ||
    bare.endsWith('.internal') ||
    bare === 'metadata.google.internal'
  ) {
    const err = new Error(`Blocked internal hostname "${bare}"`);
    err.status = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }

  if (net.isIPv6(bare) || bare.includes(':')) {
    if (isPrivateIpv6(bare)) {
      const err = new Error(`Blocked private IPv6 target "${bare}"`);
      err.status = 400;
      err.code = 'SSRF_BLOCKED';
      throw err;
    }
    return parsed.toString();
  }

  const ipv4Int = parseIpv4Integer(bare);
  if (ipv4Int !== null) {
    if (isPrivateIpv4Int(ipv4Int)) {
      const err = new Error(`Blocked private or obfuscated IPv4 target "${bare}"`);
      err.status = 400;
      err.code = 'SSRF_BLOCKED';
      throw err;
    }
  }

  return parsed.toString();
}

async function resolveAndValidateWebhookUrl(rawUrl, options = {}) {
  const normalized = validateWebhookUrl(rawUrl, options);
  const parsed = new URL(normalized);
  const bare = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const allowLoopback = Boolean(options.allowLoopback);
  if (allowLoopback && (bare === '127.0.0.1' || bare === 'localhost' || bare === '::1')) {
    return normalized;
  }
  if (net.isIP(bare)) {
    return normalized;
  }
  let records;
  try {
    records = await dns.promises.lookup(bare, { all: true, verbatim: true });
  } catch (err) {
    const dnsErr = new Error(`DNS resolution failed for webhook host "${bare}": ${err.message}`);
    dnsErr.status = 400;
    dnsErr.code = 'SSRF_DNS_RESOLUTION_FAILED';
    throw dnsErr;
  }
  for (const rec of records) {
    if (rec.family === 4) {
      const ipInt = parseIpv4Integer(rec.address);
      if (ipInt !== null && isPrivateIpv4Int(ipInt)) {
        const err = new Error(`DNS target "${bare}" resolved to private IPv4 "${rec.address}"`);
        err.status = 400;
        err.code = 'SSRF_BLOCKED';
        throw err;
      }
    } else if (rec.family === 6 && isPrivateIpv6(rec.address)) {
      const err = new Error(`DNS target "${bare}" resolved to private IPv6 "${rec.address}"`);
      err.status = 400;
      err.code = 'SSRF_BLOCKED';
      throw err;
    }
  }
  return normalized;
}

module.exports = {
  ROLE_PERMISSIONS,
  VALID_ESIG_MEANINGS,
  ESIG_MAX_PIN_FAILURES,
  ESIG_LOCKOUT_MS,
  assertNoPrototypePollution,
  canonicalize,
  sha256Hex,
  base64UrlEncode,
  base64UrlDecode,
  randomId,
  hashSecretPin,
  verifySecretPin,
  ensureSigningKeys,
  rotateSigningKey,
  getJwksDocument,
  signCertificate,
  verifyCertificateWithJwks,
  ensurePortalSecret,
  signPortalToken,
  verifyPortalToken,
  verifyActorEsigReauth,
  appendAudit,
  verifyAuditChain,
  authenticateActor,
  hasPermission,
  canAccessBessRegion,
  isPrivateIpv6,
  validateWebhookUrl,
  resolveAndValidateWebhookUrl,
};
