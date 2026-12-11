'use strict';

const crypto = require('node:crypto');
const net = require('node:net');

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const ROLE_PERMISSIONS = {
  ADMIN: new Set(['*']),
  WIND_OT_CISO: new Set([
    'overview:read',
    'farms:read',
    'farms:write',
    'farms:certify',
    'controls:read',
    'controls:write',
    'nodes:read',
    'nodes:write',
    'nodes:approve',
    'audits:read',
    'audits:write',
    'audits:approve',
    'exports:read',
    'ota:read',
    'ota:write',
    'ota:approve',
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
    'audit:read',
    'keys:rotate',
  ]),
  TSO_GRID_LIAISON: new Set([
    'overview:read',
    'farms:read',
    'farms:write',
    'farms:certify',
    'controls:read',
    'controls:write',
    'nodes:read',
    'nodes:write',
    'nodes:approve',
    'audits:read',
    'audits:write',
    'audits:approve',
    'ota:read',
    'ota:write',
    'ota:approve',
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
  SCADA_FIELD_ENGINEER: new Set([
    'overview:read',
    'farms:read',
    'farms:write',
    'controls:read',
    'controls:write',
    'nodes:read',
    'nodes:write',
    'audits:read',
    'audits:write',
    'ota:read',
    'ota:write',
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
  GRID_ZONE_OPERATOR: new Set([
    'overview:read',
    'farms:read',
    'farms:write',
    'controls:read',
    'controls:write',
    'nodes:read',
    'nodes:write',
    'audits:read',
    'audits:write',
    'ota:read',
    'ota:write',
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
    'farms:read',
    'controls:read',
    'nodes:read',
    'audits:read',
    'ota:read',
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

function generateSigningKeyRecord(kidPrefix = 'windsec_ed25519') {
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
  if (!state.portalSecret) state.portalSecret = crypto.randomBytes(32).toString('hex');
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
  const header = base64UrlEncode(canonicalize({ alg: 'HS256', typ: 'WSXP1' }));
  const body = base64UrlEncode(canonicalize(fullPayload));
  const sig = crypto.createHmac('sha256', secret).update(`${header}.${body}`).digest('base64url');
  return { token: `WSXP1.${header}.${body}.${sig}`, payload: fullPayload };
}

function verifyPortalToken(state, token) {
  try {
    if (!token || typeof token !== 'string') return { valid: false, reason: 'MISSING_TOKEN' };
    const parts = token.split('.');
    if (parts.length !== 4 || parts[0] !== 'WSXP1') return { valid: false, reason: 'MALFORMED_TOKEN' };
    const [, hB64, pB64, sB64] = parts;
    const secret = ensurePortalSecret(state);
    const expected = crypto.createHmac('sha256', secret).update(`${hB64}.${pB64}`).digest();
    const actual = base64UrlDecode(sB64);
    if (expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) {
      return { valid: false, reason: 'INVALID_SIGNATURE' };
    }
    const payload = JSON.parse(base64UrlDecode(pB64).toString('utf8'));
    if (payload.exp && Math.floor(Date.now() / 1000) > payload.exp) return { valid: false, reason: 'TOKEN_EXPIRED' };
    const revoked = new Set(state.revokedJtis || []);
    if (payload.jti && revoked.has(payload.jti)) return { valid: false, reason: 'TOKEN_REVOKED' };
    const invite = (state.portalInvites || []).find((i) => i.id === payload.inviteId);
    if (!invite || invite.status !== 'ACTIVE') return { valid: false, reason: 'INVITE_REVOKED' };
    if (invite.expiresAt && new Date(invite.expiresAt).getTime() < Date.now()) {
      return { valid: false, reason: 'INVITE_EXPIRED' };
    }
    return { valid: true, payload, invite };
  } catch (err) {
    return { valid: false, reason: err.message };
  }
}

const VALID_ESIG_MEANINGS = new Set([
  'WIND_FARM_GRID_CLEARANCE_CERTIFIED',
  'TURBINE_SAFETY_PLC_NODE_APPROVED',
  'HVDC_SUBSTATION_AUDIT_APPROVED',
  'ROTOR_FIRMWARE_OTA_RELEASE_APPROVED',
  'TSO_NIS2_GRID_INCIDENT_CLOSED',
  'TURBINE_OEM_INTEGRATOR_APPROVED',
  'WIND_OT_COMPENSATING_WAIVER_APPROVED',
  'WIND_OT_STATUTORY_SHRED_OVERRIDE',
]);

function verifyActorEsigReauth(actor, esigPin, signatureMeaning, allowedMeanings) {
  if (!actor || !actor.esigPinHash) {
    const err = new Error('Actor lacks a registered Wind OT CISO / TSO Grid Liaison e-Sig PIN');
    err.status = 401;
    err.code = 'ESIG_REAUTH_FAILED';
    throw err;
  }
  if (!esigPin || !verifySecretPin(esigPin, actor.esigPinHash)) {
    const err = new Error('Electronic signature second-factor PIN verification failed');
    err.status = 401;
    err.code = 'ESIG_REAUTH_FAILED';
    throw err;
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
    gridZone: entry.gridZone || 'ALL',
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
    if (sha256Hex(canonicalize(copy)) !== storedHash) {
      return { valid: false, brokenAt: item.seq || i + 1, reason: 'HASH_MISMATCH', count: auditLog.length };
    }
    expectedPrev = storedHash;
  }
  return { valid: true, count: auditLog.length, headHash: expectedPrev };
}

function authenticateActor(state, apiKey) {
  if (!apiKey || typeof apiKey !== 'string') return null;
  const keyHash = sha256Hex(apiKey.trim());
  for (const u of state.apiKeys || []) {
    if (!u.active) continue;
    const a = Buffer.from(u.keyHash, 'hex');
    const b = Buffer.from(keyHash, 'hex');
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) return u;
  }
  return null;
}

function hasPermission(actor, permission) {
  if (!actor || !actor.role) return false;
  const perms = ROLE_PERMISSIONS[actor.role];
  return Boolean(perms && (perms.has('*') || perms.has(permission)));
}

function canAccessGridZone(actor, gridZone) {
  if (!actor) return false;
  const scope = String(actor.gridZone || 'ALL').toUpperCase();
  if (scope === 'ALL') return true;
  if (!gridZone || String(gridZone).toUpperCase() === 'ALL') return true;
  return scope === String(gridZone).toUpperCase();
}

const ROLE_RANK = {
  ADMIN: 100,
  WIND_OT_CISO: 80,
  TSO_GRID_LIAISON: 70,
  SCADA_FIELD_ENGINEER: 50,
  GRID_ZONE_OPERATOR: 40,
  AUDITOR: 20,
};

function canManageApiKey(actor, targetRole, targetGridZone) {
  if (!actor || !actor.role) return false;
  if (actor.role === 'ADMIN') return true;
  if (actor.role !== 'WIND_OT_CISO') return false;
  const actorRank = ROLE_RANK[actor.role] || 0;
  const targetRank = ROLE_RANK[String(targetRole || '').toUpperCase()] || 999;
  if (targetRank >= actorRank) return false;
  const actorZone = String(actor.gridZone || 'ALL').toUpperCase();
  const desiredZone = String(targetGridZone || 'ALL').toUpperCase();
  if (actorZone !== 'ALL' && desiredZone !== actorZone) return false;
  return true;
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
  return a >= 224;
}

function isPrivateIpv6(rawHost) {
  const host = rawHost.replace(/^\[|\]$/g, '').toLowerCase();
  if (host === '::' || host === '::1') return true;
  if (/^(fc|fd|fe8|fe9|fea|feb|ff)/.test(host)) return true;
  // RFC 8215 (64:ff9b::/96), RFC 6666 (100::/64), RFC 5180 (2001:2::/48), Doc (2001:db8::/32), Teredo (2001::/32), 6to4 (2002::/16)
  if (/^(64:ff9b:|100:|2001:2:|2001:db8:|2001:0?:|2002:)/.test(host)) return true;
  const mappedDot = host.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mappedDot) {
    const ipInt = parseIpv4Integer(mappedDot[1]);
    return ipInt !== null && isPrivateIpv4Int(ipInt);
  }
  const mappedHex = host.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mappedHex) {
    return isPrivateIpv4Int(((parseInt(mappedHex[1], 16) << 16) | parseInt(mappedHex[2], 16)) >>> 0);
  }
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
  const bare = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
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
  if (ipv4Int !== null && isPrivateIpv4Int(ipv4Int)) {
    const err = new Error(`Blocked private or obfuscated IPv4 target "${bare}"`);
    err.status = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }
  return parsed.toString();
}

module.exports = {
  ROLE_PERMISSIONS,
  VALID_ESIG_MEANINGS,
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
  canAccessGridZone,
  canManageApiKey,
  ROLE_RANK,
  validateWebhookUrl,
};
