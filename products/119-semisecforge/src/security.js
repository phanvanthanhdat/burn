'use strict';

const crypto = require('node:crypto');
const net = require('node:net');

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const ROLE_PERMISSIONS = {
  ADMIN: new Set(['*']),
  FAB_CYBER_DIRECTOR: new Set([
    'overview:read',
    'fabs:read',
    'fabs:write',
    'fabs:certify',
    'controls:read',
    'controls:write',
    'tools:read',
    'tools:write',
    'tools:approve',
    'mfei:read',
    'mfei:write',
    'mfei:approve',
    'patches:read',
    'patches:write',
    'patches:approve',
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
  CLEANROOM_OT_MGR: new Set([
    'overview:read',
    'fabs:read',
    'fabs:write',
    'fabs:certify',
    'controls:read',
    'controls:write',
    'tools:read',
    'tools:write',
    'tools:approve',
    'mfei:read',
    'mfei:write',
    'mfei:approve',
    'patches:read',
    'patches:write',
    'patches:approve',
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
  TOOL_SECURITY_ENGINEER: new Set([
    'overview:read',
    'fabs:read',
    'fabs:write',
    'controls:read',
    'controls:write',
    'tools:read',
    'tools:write',
    'mfei:read',
    'mfei:write',
    'patches:read',
    'patches:write',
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
  JURISDICTION_LIAISON: new Set([
    'overview:read',
    'fabs:read',
    'fabs:write',
    'controls:read',
    'controls:write',
    'tools:read',
    'tools:write',
    'mfei:read',
    'mfei:write',
    'patches:read',
    'patches:write',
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
    'fabs:read',
    'controls:read',
    'tools:read',
    'mfei:read',
    'patches:read',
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

function generateSigningKeyRecord(kidPrefix = 'semisec_ed25519') {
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
  next.createdBy = actor ? actor.id : 'system';
  state.signingKeys.unshift(next);
  state.signingKeys = state.signingKeys.slice(0, 8);
  return {
    kid: next.kid,
    activeCount: state.signingKeys.filter((k) => k.status === 'ACTIVE').length,
    publishedCount: state.signingKeys.filter((k) => k.status === 'ACTIVE' || k.status === 'PREVIOUS').length,
  };
}

function getJwksDocument(state) {
  ensureSigningKeys(state);
  const published = state.signingKeys.filter((k) => k.status === 'ACTIVE' || k.status === 'PREVIOUS');
  return {
    keys: published.map((k) => ({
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

function signCertificate(state, prefix, payload) {
  const activeKey = ensureSigningKeys(state);
  const header = { alg: 'EdDSA', typ: prefix, kid: activeKey.kid };
  const headerB64 = base64UrlEncode(Buffer.from(canonicalize(header), 'utf8'));
  const payloadB64 = base64UrlEncode(Buffer.from(canonicalize(payload), 'utf8'));
  const signingInput = `${prefix}.${headerB64}.${payloadB64}`;
  const privKeyObj = crypto.createPrivateKey(activeKey.privatePem);
  const sig = crypto.sign(null, Buffer.from(signingInput, 'utf8'), privKeyObj);
  const sigB64 = base64UrlEncode(sig);
  const token = `${signingInput}.${sigB64}`;
  return {
    certificate: token,
    prefix,
    kid: activeKey.kid,
    payloadSha256: sha256Hex(canonicalize(payload)),
    issuedAt: payload.issuedAt || new Date().toISOString(),
  };
}

function verifyEd25519Certificate(token, jwksOrKeys, expectedPrefix) {
  try {
    const parts = String(token || '').trim().split('.');
    if (parts.length !== 4) {
      return { valid: false, reason: 'MALFORMED_TOKEN' };
    }
    const [prefix, headerB64, payloadB64, sigB64] = parts;
    if (expectedPrefix && prefix !== expectedPrefix) {
      return { valid: false, reason: 'PREFIX_MISMATCH' };
    }
    const header = JSON.parse(base64UrlDecode(headerB64).toString('utf8'));
    const payload = JSON.parse(base64UrlDecode(payloadB64).toString('utf8'));
    const keys = Array.isArray(jwksOrKeys) ? jwksOrKeys : jwksOrKeys && jwksOrKeys.keys ? jwksOrKeys.keys : [];
    const keyRec = keys.find((k) => k.kid === header.kid);
    if (!keyRec) {
      return { valid: false, reason: 'UNKNOWN_KID' };
    }
    const pubKey = keyRec.publicPem
      ? crypto.createPublicKey(keyRec.publicPem)
      : crypto.createPublicKey({
          key: { kty: 'OKP', crv: 'Ed25519', x: keyRec.x },
          format: 'jwk',
        });
    const signingInput = `${prefix}.${headerB64}.${payloadB64}`;
    const sigBuf = base64UrlDecode(sigB64);
    const ok = crypto.verify(null, Buffer.from(signingInput, 'utf8'), pubKey, sigBuf);
    if (!ok) {
      return { valid: false, reason: 'INVALID_SIGNATURE' };
    }
    return { valid: true, prefix, header, payload };
  } catch (err) {
    return { valid: false, reason: `VERIFY_ERROR:${err.message}` };
  }
}

function ensurePortalSecret(state) {
  if (!state.portalHmacSecret) {
    state.portalHmacSecret = crypto.randomBytes(32).toString('hex');
  }
  return state.portalHmacSecret;
}

function issuePortalToken(state, claims, ttlSeconds = 7200) {
  const secret = ensurePortalSecret(state);
  const nowSec = Math.floor(Date.now() / 1000);
  const jti = randomId('jti');
  const fullClaims = {
    ...claims,
    jti,
    iat: nowSec,
    exp: nowSec + ttlSeconds,
  };
  const headerB64 = base64UrlEncode(Buffer.from(canonicalize({ alg: 'HS256', typ: 'SMXP1' }), 'utf8'));
  const payloadB64 = base64UrlEncode(Buffer.from(canonicalize(fullClaims), 'utf8'));
  const input = `SMXP1.${headerB64}.${payloadB64}`;
  const sigB64 = base64UrlEncode(crypto.createHmac('sha256', secret).update(input).digest());
  return {
    token: `${input}.${sigB64}`,
    jti,
    expiresAt: new Date(fullClaims.exp * 1000).toISOString(),
    claims: fullClaims,
  };
}

function verifyPortalToken(state, token) {
  try {
    const parts = String(token || '').trim().split('.');
    if (parts.length !== 4 || parts[0] !== 'SMXP1') {
      return { valid: false, reason: 'MALFORMED_PORTAL_TOKEN' };
    }
    const [prefix, headerB64, payloadB64, sigB64] = parts;
    const secret = ensurePortalSecret(state);
    const input = `${prefix}.${headerB64}.${payloadB64}`;
    const expected = crypto.createHmac('sha256', secret).update(input).digest();
    const actual = base64UrlDecode(sigB64);
    if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) {
      return { valid: false, reason: 'INVALID_PORTAL_SIGNATURE' };
    }
    const claims = JSON.parse(base64UrlDecode(payloadB64).toString('utf8'));
    if (claims.exp && claims.exp < Math.floor(Date.now() / 1000)) {
      return { valid: false, reason: 'PORTAL_TOKEN_EXPIRED' };
    }
    const revokedJtis = state.revokedPortalJtis || [];
    if (revokedJtis.includes(claims.jti)) {
      return { valid: false, reason: 'PORTAL_TOKEN_REVOKED' };
    }
    const invite = (state.portalInvites || []).find((i) => i.id === claims.inviteId);
    if (!invite || invite.revoked) {
      return { valid: false, reason: 'PORTAL_INVITE_REVOKED' };
    }
    return { valid: true, claims, invite };
  } catch (err) {
    return { valid: false, reason: `PORTAL_VERIFY_ERROR:${err.message}` };
  }
}

function authenticateActor(state, req) {
  const apiKeyHeader = req.headers['x-api-key'];
  const authHeader = req.headers.authorization || '';
  let rawKey = apiKeyHeader ? String(apiKeyHeader).trim() : '';
  if (!rawKey && authHeader.toLowerCase().startsWith('bearer ')) {
    rawKey = authHeader.slice(7).trim();
  }
  if (!rawKey) return null;
  const keyHash = sha256Hex(rawKey);
  const found = (state.users || []).find((u) => {
    if (!u.active) return false;
    const stored = Buffer.from(String(u.apiKeySha256 || ''), 'hex');
    const actual = Buffer.from(keyHash, 'hex');
    return stored.length === actual.length && crypto.timingSafeEqual(stored, actual);
  });
  if (!found) return null;
  return {
    id: found.id,
    name: found.name,
    email: found.email,
    role: found.role,
    jurisdictionScope: found.jurisdictionScope || 'ALL',
    pinHash: found.pinHash || null,
  };
}

function hasPermission(actor, permission) {
  if (!actor) return false;
  const perms = ROLE_PERMISSIONS[actor.role];
  if (!perms) return false;
  return perms.has('*') || perms.has(permission);
}

function canAccessJurisdiction(actor, jurisdiction) {
  if (!actor) return false;
  if (!actor.jurisdictionScope || actor.jurisdictionScope === 'ALL') return true;
  if (!jurisdiction || jurisdiction === 'ALL') return true;
  return String(actor.jurisdictionScope).toUpperCase() === String(jurisdiction).toUpperCase();
}

function assertDualControlAndPin(actor, creatorId, pin) {
  if (creatorId && actor && actor.id === creatorId) {
    const err = new Error(
      `Separation of Duties (SoD) violation: creator "${creatorId}" cannot self-approve this semiconductor fab compliance artifact`
    );
    err.status = 409;
    err.code = 'SOD_VIOLATION';
    throw err;
  }
  if (!actor || !actor.pinHash) {
    const err = new Error('Approver does not have an enrolled 2FA e-Signature PIN');
    err.status = 403;
    err.code = 'ESIG_PIN_NOT_ENROLLED';
    throw err;
  }
  if (!pin || !verifySecretPin(pin, actor.pinHash)) {
    const err = new Error('Invalid 2FA e-Signature PIN for dual-control sign-off');
    err.status = 401;
    err.code = 'INVALID_ESIG_PIN';
    throw err;
  }
}

function appendAudit(state, entry) {
  if (!Array.isArray(state.auditLog)) state.auditLog = [];
  const prevHash = state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1].entryHash : 'GENESIS_SEMISECFORGE_V1';
  const seq = state.auditLog.length + 1;
  const record = {
    seq,
    id: randomId('aud'),
    ts: new Date().toISOString(),
    action: entry.action,
    actorId: entry.actorId || 'system',
    actorRole: entry.actorRole || 'SYSTEM',
    fabId: entry.fabId || null,
    jurisdiction: entry.jurisdiction || 'ALL',
    resourceType: entry.resourceType || null,
    resourceId: entry.resourceId || null,
    details: entry.details || {},
    prevHash,
  };
  record.entryHash = sha256Hex(canonicalize(record));
  state.auditLog.push(record);
  return record;
}

function verifyAuditChain(state) {
  const entries = Array.isArray(state.auditLog) ? state.auditLog : [];
  let expectedPrev = 'GENESIS_SEMISECFORGE_V1';
  for (let i = 0; i < entries.length; i += 1) {
    const e = entries[i];
    if (e.prevHash !== expectedPrev) {
      return { valid: false, brokenAtSeq: e.seq || i + 1, reason: 'PREV_HASH_MISMATCH', total: entries.length };
    }
    const copy = { ...e };
    delete copy.entryHash;
    const recomputed = sha256Hex(canonicalize(copy));
    if (recomputed !== e.entryHash) {
      return { valid: false, brokenAtSeq: e.seq || i + 1, reason: 'ENTRY_HASH_TAMPERED', total: entries.length };
    }
    expectedPrev = e.entryHash;
  }
  return { valid: true, total: entries.length, headHash: expectedPrev };
}

function isObfuscatedIpHost(rawHost) {
  const h = String(rawHost || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return true;
  if (/^\d+$/.test(h)) return true;
  if (/^0x[0-9a-f]+$/.test(h)) return true;
  const parts = h.split('.');
  if (parts.length >= 2 && parts.length <= 4 && parts.every((p) => /^(0x[0-9a-f]+|\d+)$/.test(p))) {
    if (parts.length !== 4) return true;
    for (const p of parts) {
      if (p.startsWith('0x') || (p.length > 1 && p.startsWith('0'))) return true;
    }
  }
  return false;
}

function isPrivateOrForbiddenIp(ip) {
  const clean = String(ip || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (clean === '::1' || clean === '::' || clean.startsWith('fc') || clean.startsWith('fd') || clean.startsWith('fe80:')) {
    return true;
  }
  if (clean.startsWith('::ffff:')) {
    return isPrivateOrForbiddenIp(clean.slice(7));
  }
  const m = clean.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function extractRawAuthorityHost(urlStr) {
  const match = String(urlStr || '').trim().match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]+)/);
  if (!match) return '';
  let authority = match[1];
  const atIdx = authority.lastIndexOf('@');
  if (atIdx >= 0) authority = authority.slice(atIdx + 1);
  if (authority.startsWith('[')) {
    const endIdx = authority.indexOf(']');
    return endIdx > 0 ? authority.slice(0, endIdx + 1) : authority;
  }
  const colonIdx = authority.indexOf(':');
  return colonIdx >= 0 ? authority.slice(0, colonIdx) : authority;
}

function validateWebhookUrl(rawUrl, options = {}) {
  const allowLoopback = Boolean(options.allowLoopback);
  const str = String(rawUrl || '').trim();
  if (!/^https?:\/\//i.test(str)) {
    const err = new Error('Webhook URL must use http:// or https:// protocol');
    err.status = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }
  const rawHost = extractRawAuthorityHost(str);
  if (!rawHost || isObfuscatedIpHost(rawHost)) {
    const err = new Error('Obfuscated IP literal host is blocked by SSRF guard');
    err.status = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }
  let parsed;
  try {
    parsed = new URL(str);
  } catch {
    const err = new Error('Malformed webhook URL');
    err.status = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    const err = new Error('Webhook protocol must be http or https');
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
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]';
  if (isLoopback) {
    if (!allowLoopback) {
      const err = new Error('Loopback webhook target blocked by SSRF policy');
      err.status = 400;
      err.code = 'SSRF_BLOCKED';
      throw err;
    }
    return parsed.toString();
  }
  if (host.endsWith('.local') || host.endsWith('.internal') || host === 'metadata.google.internal') {
    const err = new Error('Internal metadata/local host blocked by SSRF policy');
    err.status = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }
  const stripped = host.replace(/^\[|\]$/g, '');
  if (net.isIP(stripped) && isPrivateOrForbiddenIp(stripped)) {
    const err = new Error('Private/link-local/reserved IP blocked by SSRF policy');
    err.status = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }
  return parsed.toString();
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function csvSafeCell(value) {
  let s = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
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
  getJwksDocument,
  signCertificate,
  verifyEd25519Certificate,
  ensurePortalSecret,
  issuePortalToken,
  verifyPortalToken,
  authenticateActor,
  hasPermission,
  canAccessJurisdiction,
  assertDualControlAndPin,
  appendAudit,
  verifyAuditChain,
  validateWebhookUrl,
  escapeHtml,
  csvSafeCell,
};
