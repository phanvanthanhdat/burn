'use strict';

const crypto = require('node:crypto');
const dns = require('node:dns');
const net = require('node:net');

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const ESIG_MAX_FAILURES = 5;
const ESIG_LOCKOUT_MS = 15 * 60 * 1000;
const PORTAL_PIN_MAX_FAILURES = 5;
const PORTAL_PIN_LOCKOUT_MS = 15 * 60 * 1000;

const ROLE_PERMISSIONS = {
  ADMIN: new Set(['*']),
  ROBOTICS_SAFETY_DIRECTOR: new Set([
    'overview:read',
    'cells:read',
    'cells:write',
    'cells:certify',
    'controls:read',
    'controls:write',
    'safety_assets:read',
    'safety_assets:write',
    'safety_assets:approve',
    'audits:read',
    'audits:write',
    'audits:approve',
    'firmware_releases:read',
    'firmware_releases:write',
    'firmware_releases:approve',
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
    'keys:admin',
  ]),
  FUNCTIONAL_SAFETY_OFFICER: new Set([
    'overview:read',
    'cells:read',
    'cells:write',
    'cells:certify',
    'controls:read',
    'controls:write',
    'safety_assets:read',
    'safety_assets:write',
    'safety_assets:approve',
    'audits:read',
    'audits:write',
    'audits:approve',
    'firmware_releases:read',
    'firmware_releases:write',
    'firmware_releases:approve',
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
  PLC_OT_ENGINEER: new Set([
    'overview:read',
    'cells:read',
    'cells:write',
    'controls:read',
    'controls:write',
    'safety_assets:read',
    'safety_assets:write',
    'audits:read',
    'audits:write',
    'firmware_releases:read',
    'firmware_releases:write',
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
  REGIONAL_EHS_LIAISON: new Set([
    'overview:read',
    'cells:read',
    'cells:write',
    'controls:read',
    'controls:write',
    'safety_assets:read',
    'safety_assets:write',
    'audits:read',
    'audits:write',
    'firmware_releases:read',
    'firmware_releases:write',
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
    'cells:read',
    'controls:read',
    'safety_assets:read',
    'audits:read',
    'firmware_releases:read',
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

function generateSigningKeyRecord(kidPrefix = 'robosec_ed25519') {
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
    const payload = JSON.parse(base64UrlDecode(pB64).toString('utf8'));
    if (!header || typeof header !== 'object' || Array.isArray(header)) {
      return { valid: false, reason: 'INVALID_HEADER' };
    }
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      return { valid: false, reason: 'INVALID_PAYLOAD' };
    }
    if (header.alg !== 'EdDSA') {
      return { valid: false, reason: `UNSUPPORTED_ALG:${header.alg}` };
    }
    // Prevent certificate type-confusion / prefix-swap forgery: signed header.typ MUST match outer prefix
    if (!header.typ || header.typ !== prefix) {
      return { valid: false, reason: `TYPE_CONFUSION:${header.typ || 'MISSING'}!=${prefix}` };
    }
    if (expectedPrefix && header.typ !== expectedPrefix) {
      return { valid: false, reason: `TYP_MISMATCH:${header.typ}!=${expectedPrefix}` };
    }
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
  const header = base64UrlEncode(canonicalize({ alg: 'HS256', typ: 'RBXP1' }));
  const body = base64UrlEncode(canonicalize(fullPayload));
  const sig = crypto.createHmac('sha256', secret).update(`${header}.${body}`).digest('base64url');
  return {
    token: `RBXP1.${header}.${body}.${sig}`,
    payload: fullPayload,
  };
}

function verifyPortalToken(state, token) {
  try {
    if (!token || typeof token !== 'string') return { valid: false, reason: 'MISSING_TOKEN' };
    const parts = token.split('.');
    if (parts.length !== 4 || parts[0] !== 'RBXP1') return { valid: false, reason: 'MALFORMED_TOKEN' };
    const [, hB64, pB64, sB64] = parts;
    const secret = ensurePortalSecret(state);
    const expected = crypto.createHmac('sha256', secret).update(`${hB64}.${pB64}`).digest();
    const actual = base64UrlDecode(sB64);
    if (expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) {
      return { valid: false, reason: 'INVALID_SIGNATURE' };
    }
    const header = JSON.parse(base64UrlDecode(hB64).toString('utf8'));
    if (!header || header.alg !== 'HS256' || header.typ !== 'RBXP1') {
      return { valid: false, reason: 'INVALID_TOKEN_HEADER' };
    }
    const payload = JSON.parse(base64UrlDecode(pB64).toString('utf8'));
    if (!payload || typeof payload !== 'object' || !Number.isFinite(Number(payload.exp))) {
      return { valid: false, reason: 'MISSING_EXP' };
    }
    if (Math.floor(Date.now() / 1000) > Number(payload.exp)) {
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
  'EU_MACHINERY_CE_DOC_CERTIFIED',
  'SAFETY_PLC_STO_AIRGAP_APPROVED',
  'ISO10218_NOTIFIED_BODY_AUDIT_APPROVED',
  'SIGNED_SAFETY_FIRMWARE_APPROVED',
  'ROBOT_SAFETY_CYBER_INCIDENT_CLOSED',
  'ROBOT_OEM_INTEGRATOR_APPROVED',
  'MACHINERY_COMPENSATING_WAIVER_APPROVED',
  'ANNEX_IV_STATUTORY_SHRED_OVERRIDE',
]);

function checkPinLockout(lockMap, key, maxFailures, lockoutMs, errCode, label) {
  if (!lockMap || !key) return;
  const rec = lockMap.get(key);
  if (!rec) return;
  const now = Date.now();
  if (rec.lockedUntil && now < rec.lockedUntil) {
    const retryAfterSec = Math.max(1, Math.ceil((rec.lockedUntil - now) / 1000));
    const err = new Error(`${label} temporarily locked after ${maxFailures} failed PIN attempts; retry in ${retryAfterSec}s`);
    err.status = 429;
    err.code = errCode;
    err.retryAfterSec = retryAfterSec;
    throw err;
  }
  if (rec.lockedUntil && now >= rec.lockedUntil) {
    lockMap.delete(key);
  }
}

function recordPinFailure(lockMap, key, maxFailures, lockoutMs) {
  if (!lockMap || !key) return null;
  const now = Date.now();
  const rec = lockMap.get(key) || { count: 0, firstAt: now, lockedUntil: 0 };
  if (now - rec.firstAt > lockoutMs) {
    rec.count = 0;
    rec.firstAt = now;
    rec.lockedUntil = 0;
  }
  rec.count += 1;
  if (rec.count >= maxFailures) {
    rec.lockedUntil = now + lockoutMs;
  }
  lockMap.set(key, rec);
  return rec;
}

function clearPinFailures(lockMap, key) {
  if (lockMap && key) lockMap.delete(key);
}

function verifyActorEsigReauth(actor, esigPin, signatureMeaning, allowedMeanings, lockMap) {
  if (!actor || !actor.esigPinHash) {
    const err = new Error('Actor does not have a registered Functional Safety / Robotics Director e-Signature PIN');
    err.status = 401;
    err.code = 'ESIG_REAUTH_FAILED';
    throw err;
  }
  checkPinLockout(
    lockMap,
    actor.id,
    ESIG_MAX_FAILURES,
    ESIG_LOCKOUT_MS,
    'ESIG_PIN_LOCKED',
    `e-Signature PIN for actor "${actor.id}"`
  );
  if (!esigPin || !verifySecretPin(esigPin, actor.esigPinHash)) {
    const rec = recordPinFailure(lockMap, actor.id, ESIG_MAX_FAILURES, ESIG_LOCKOUT_MS);
    if (rec && rec.lockedUntil && rec.lockedUntil > Date.now()) {
      const retryAfterSec = Math.max(1, Math.ceil((rec.lockedUntil - Date.now()) / 1000));
      const lockErr = new Error(
        `e-Signature PIN locked for actor "${actor.id}" after ${ESIG_MAX_FAILURES} consecutive failures`
      );
      lockErr.status = 429;
      lockErr.code = 'ESIG_PIN_LOCKED';
      lockErr.retryAfterSec = retryAfterSec;
      throw lockErr;
    }
    const err = new Error('Electronic signature second-factor PIN verification failed');
    err.status = 401;
    err.code = 'ESIG_REAUTH_FAILED';
    throw err;
  }
  clearPinFailures(lockMap, actor.id);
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

function canAccessRobotRegion(actor, robotRegion) {
  if (!actor) return false;
  const scope = String(actor.regionScope || 'ALL').toUpperCase();
  if (scope === 'ALL') return true;
  if (!robotRegion || String(robotRegion).toUpperCase() === 'ALL') return true;
  return scope === String(robotRegion).toUpperCase();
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
  const c = (ipInt >>> 8) & 0xff;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function expandIpv6Groups(rawHost) {
  let host = rawHost.replace(/^\[|\]$/g, '').toLowerCase();
  const zoneIdx = host.indexOf('%');
  if (zoneIdx !== -1) host = host.slice(0, zoneIdx);

  // Handle embedded IPv4 tail (e.g., ::ffff:127.0.0.1 or 0:0:0:0:0:ffff:127.0.0.1)
  const v4Tail = host.match(/^(.*):(\d+\.\d+\.\d+\.\d+)$/);
  if (v4Tail) {
    const ipInt = parseIpv4Integer(v4Tail[2]);
    if (ipInt === null) return null;
    const hi = ((ipInt >>> 16) & 0xffff).toString(16);
    const lo = (ipInt & 0xffff).toString(16);
    host = `${v4Tail[1]}:${hi}:${lo}`;
  }

  const halves = host.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (halves.length === 1 && left.length !== 8) return null;
  if (halves.length === 2 && left.length + right.length >= 8) return null;
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  const groups = [...left, ...Array(missing).fill('0'), ...right];
  if (groups.length !== 8) return null;
  const parsed = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    parsed.push(parseInt(g, 16));
  }
  return parsed;
}

function isPrivateIpv6(rawHost) {
  const groups = expandIpv6Groups(rawHost);
  if (!groups) return true; // Fail closed on malformed IPv6
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups;
  const allZeroPrefix = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0;
  // Unspecified (::) or Loopback (::1)
  if (allZeroPrefix && g5 === 0 && g6 === 0 && (g7 === 0 || g7 === 1)) return true;
  // IPv4-mapped (::ffff:0:0/96) & IPv4-compatible (::/96) & IPv4-translated (::ffff:0:0:0/96)
  if ((allZeroPrefix && (g5 === 0xffff || g5 === 0)) || (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0)) {
    const ipInt = ((g6 << 16) | g7) >>> 0;
    return isPrivateIpv4Int(ipInt);
  }
  // NAT64 local-use prefix (RFC 8215 64:ff9b:1::/48) is unconditionally private
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 1) return true;
  // NAT64 well-known prefix (RFC 6052 64:ff9b::/96) embedding private IPv4 in g6:g7
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    const ipInt = ((g6 << 16) | g7) >>> 0;
    return isPrivateIpv4Int(ipInt);
  }
  // Discard-Only (RFC 6666 100::/64) & Benchmarking (RFC 5180 2001:2::/48)
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return true;
  if (g0 === 0x2001 && g1 === 0x0002 && g2 === 0) return true;
  // 6to4 (2002::/16) embedding private IPv4 in g1:g2
  if (g0 === 0x2002) {
    const ipInt = ((g1 << 16) | g2) >>> 0;
    if (isPrivateIpv4Int(ipInt)) return true;
  }
  // Teredo (2001:0000::/32)
  if (g0 === 0x2001 && g1 === 0x0000) return true;
  // Unique Local (fc00::/7), Link-Local (fe80::/10), Site-Local (fec0::/10), Multicast (ff00::/8)
  if ((g0 & 0xfe00) === 0xfc00) return true;
  if ((g0 & 0xffc0) === 0xfe80) return true;
  if ((g0 & 0xffc0) === 0xfec0) return true;
  if ((g0 & 0xff00) === 0xff00) return true;
  // Documentation (2001:db8::/32)
  if (g0 === 0x2001 && g1 === 0x0db8) return true;
  return false;
}

function isPrivateIpAddress(address) {
  const bare = String(address || '').trim().replace(/^\[|\]$/g, '');
  if (!bare) return true;
  if (net.isIPv6(bare) || bare.includes(':')) {
    return isPrivateIpv6(bare);
  }
  const ipInt = parseIpv4Integer(bare);
  if (ipInt !== null) return isPrivateIpv4Int(ipInt);
  return true;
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
  const bare = hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '');

  const rawAuthMatch = rawUrl.match(/^https?:\/\/([^/?#]+)/i);
  const rawAuth = rawAuthMatch ? rawAuthMatch[1].toLowerCase() : '';
  const rawHostOnly = (rawAuth.startsWith('[')
    ? rawAuth.replace(/^(\[[^\]]+\]).*$/, '$1')
    : rawAuth.replace(/:\d+$/, '')
  ).replace(/\.+$/, '');

  if (
    allowLoopback &&
    (rawHostOnly === '127.0.0.1' || rawHostOnly === 'localhost' || rawHostOnly === '[::1]') &&
    (bare === '127.0.0.1' || bare === 'localhost' || bare === '::1')
  ) {
    return parsed.toString();
  }

  if (
    !bare ||
    bare === 'localhost' ||
    bare.endsWith('.localhost') ||
    bare.endsWith('.local') ||
    bare.endsWith('.internal') ||
    bare === 'metadata.google.internal' ||
    bare === 'metadata' ||
    bare === 'instance-data'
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

async function resolveAndValidateWebhookTarget(rawUrl, options = {}) {
  const validated = validateWebhookUrl(rawUrl, options);
  const allowLoopback = Boolean(options.allowLoopback);
  const parsed = new URL(validated);
  const bare = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (allowLoopback && (bare === '127.0.0.1' || bare === 'localhost' || bare === '::1')) {
    const family = bare === '::1' ? 6 : 4;
    const address = bare === 'localhost' ? '127.0.0.1' : bare;
    return { url: validated, hostname: bare, address, family };
  }
  const ipFamily = net.isIP(bare);
  if (ipFamily !== 0) {
    return { url: validated, hostname: bare, address: bare, family: ipFamily };
  }
  const lookupFn = options.dnsLookup || dns.promises.lookup;
  let records;
  try {
    records = await lookupFn(bare, { all: true });
  } catch {
    const err = new Error(`DNS resolution failed for webhook host "${bare}"`);
    err.status = 400;
    err.code = 'SSRF_DNS_FAILED';
    throw err;
  }
  const list = Array.isArray(records) ? records : [records];
  if (list.length === 0) {
    const err = new Error(`Webhook host "${bare}" resolved to no IP addresses`);
    err.status = 400;
    err.code = 'SSRF_DNS_FAILED';
    throw err;
  }
  for (const r of list) {
    if (isPrivateIpAddress(r.address)) {
      const err = new Error(`Blocked DNS resolution of "${bare}" to private IP "${r.address}"`);
      err.status = 400;
      err.code = 'SSRF_BLOCKED';
      throw err;
    }
  }
  const first = list[0];
  const resolvedFamily = first.family || net.isIP(first.address) || 4;
  return { url: validated, hostname: bare, address: first.address, family: resolvedFamily };
}

async function validateWebhookUrlAsync(rawUrl, options = {}) {
  const target = await resolveAndValidateWebhookTarget(rawUrl, options);
  return target.url;
}

function canManageApiKey(actor, targetRole, targetRegionScope) {
  if (!actor) return { allowed: false, reason: 'Missing actor' };
  const actorRole = String(actor.role || '').toUpperCase();
  const desiredRole = String(targetRole || '').toUpperCase();
  const actorScope = String(actor.regionScope || 'ALL').toUpperCase();
  const desiredScope = String(targetRegionScope || 'ALL').toUpperCase();

  if (actorRole === 'ADMIN') return { allowed: true };
  if (desiredRole === 'ADMIN') {
    return {
      allowed: false,
      reason: `Role ${actorRole} cannot create or revoke ADMIN wildcard API keys`,
    };
  }
  if (actorScope !== 'ALL' && (desiredScope === 'ALL' || desiredScope !== actorScope)) {
    return {
      allowed: false,
      reason: `Region-scoped actor (${actorScope}) cannot manage API keys for scope ${desiredScope}`,
    };
  }
  return { allowed: true };
}

module.exports = {
  ROLE_PERMISSIONS,
  VALID_ESIG_MEANINGS,
  ESIG_MAX_FAILURES,
  ESIG_LOCKOUT_MS,
  PORTAL_PIN_MAX_FAILURES,
  PORTAL_PIN_LOCKOUT_MS,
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
  checkPinLockout,
  recordPinFailure,
  clearPinFailures,
  verifyActorEsigReauth,
  appendAudit,
  verifyAuditChain,
  authenticateActor,
  hasPermission,
  canAccessRobotRegion,
  canManageApiKey,
  isPrivateIpv6,
  isPrivateIpAddress,
  resolveAndValidateWebhookTarget,
  validateWebhookUrl,
  validateWebhookUrlAsync,
};
