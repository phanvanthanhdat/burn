'use strict';

const crypto = require('node:crypto');
const net = require('node:net');

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const ROLE_PERMISSIONS = {
  ADMIN: new Set(['*']),
  DC_OT_CISO: new Set([
    'overview:read',
    'facilities:read',
    'facilities:write',
    'facilities:certify',
    'eed:read',
    'eed:write',
    'eed:certify',
    'controls:read',
    'controls:write',
    'subsystems:read',
    'subsystems:write',
    'subsystems:approve',
    'audits:read',
    'audits:write',
    'audits:approve',
    'exports:read',
    'firmware:read',
    'firmware:write',
    'firmware:approve',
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
  FACILITY_MEP_DIRECTOR: new Set([
    'overview:read',
    'facilities:read',
    'facilities:write',
    'facilities:certify',
    'eed:read',
    'eed:write',
    'eed:certify',
    'controls:read',
    'controls:write',
    'subsystems:read',
    'subsystems:write',
    'subsystems:approve',
    'audits:read',
    'audits:write',
    'audits:approve',
    'firmware:read',
    'firmware:write',
    'firmware:approve',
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
  BMS_EPMS_ENGINEER: new Set([
    'overview:read',
    'facilities:read',
    'facilities:write',
    'eed:read',
    'eed:write',
    'controls:read',
    'controls:write',
    'subsystems:read',
    'subsystems:write',
    'audits:read',
    'audits:write',
    'firmware:read',
    'firmware:write',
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
  NOC_OPERATOR: new Set([
    'overview:read',
    'facilities:read',
    'eed:read',
    'controls:read',
    'subsystems:read',
    'subsystems:write',
    'audits:read',
    'firmware:read',
    'incidents:read',
    'incidents:write',
    'vendors:read',
    'waivers:read',
    'vault:read',
    'exports:read',
    'audit:read',
  ]),
  AUDITOR: new Set([
    'overview:read',
    'facilities:read',
    'eed:read',
    'controls:read',
    'subsystems:read',
    'audits:read',
    'firmware:read',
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

function constantTimeStringEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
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

function generateSigningKeyRecord(kidPrefix = 'dcsec_ed25519') {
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
    keys: state.signingKeys.map((k) => ({
      kid: k.kid,
      kty: k.kty,
      crv: k.crv,
      alg: k.alg,
      use: k.use,
      x: k.x,
      status: k.status,
      createdAt: k.createdAt,
      rotatedAt: k.rotatedAt || null,
    })),
  };
}

function signCertificate(state, certType, payload) {
  const activeKey = ensureSigningKeys(state);
  const envelope = {
    version: '1.0',
    certType: String(certType).toUpperCase(),
    kid: activeKey.kid,
    alg: 'EdDSA',
    issuedAt: new Date().toISOString(),
    payload,
  };
  const canonicalPayload = canonicalize(envelope);
  const payloadB64 = base64UrlEncode(Buffer.from(canonicalPayload, 'utf8'));
  const privateKeyObj = crypto.createPrivateKey(activeKey.privatePem);
  const sigBuf = crypto.sign(null, Buffer.from(payloadB64, 'utf8'), privateKeyObj);
  const sigB64 = base64UrlEncode(sigBuf);
  const token = `${envelope.certType}.${payloadB64}.${sigB64}`;
  const record = {
    id: randomId('cert'),
    certType: envelope.certType,
    kid: activeKey.kid,
    issuedAt: envelope.issuedAt,
    digestSha256: sha256Hex(canonicalPayload),
    payload,
    token,
  };
  if (!Array.isArray(state.certificates)) state.certificates = [];
  state.certificates.unshift(record);
  state.certificates = state.certificates.slice(0, 300);
  return record;
}

function verifyCertificateToken(token, jwksOrState) {
  if (!token || typeof token !== 'string') {
    return { valid: false, reason: 'MISSING_TOKEN' };
  }
  const parts = token.trim().split('.');
  if (parts.length !== 3) {
    return { valid: false, reason: 'MALFORMED_TOKEN' };
  }
  const [prefix, payloadB64, sigB64] = parts;
  let envelope;
  try {
    const raw = base64UrlDecode(payloadB64).toString('utf8');
    envelope = JSON.parse(raw);
  } catch {
    return { valid: false, reason: 'INVALID_PAYLOAD_ENCODING' };
  }
  if (!envelope || envelope.certType !== prefix || !envelope.kid) {
    return { valid: false, reason: 'CERT_TYPE_OR_KID_MISMATCH' };
  }

  const keys = Array.isArray(jwksOrState && jwksOrState.keys)
    ? jwksOrState.keys
    : Array.isArray(jwksOrState && jwksOrState.signingKeys)
      ? jwksOrState.signingKeys
      : [];

  const keyRec = keys.find((k) => k.kid === envelope.kid);
  if (!keyRec) {
    return { valid: false, reason: 'UNKNOWN_KID', kid: envelope.kid };
  }

  try {
    let pubKeyObj;
    if (keyRec.publicPem) {
      pubKeyObj = crypto.createPublicKey(keyRec.publicPem);
    } else if (keyRec.x) {
      pubKeyObj = crypto.createPublicKey({
        key: { kty: 'OKP', crv: 'Ed25519', x: keyRec.x },
        format: 'jwk',
      });
    } else {
      return { valid: false, reason: 'INVALID_PUBLIC_KEY' };
    }
    const sigBuf = base64UrlDecode(sigB64);
    const verified = crypto.verify(null, Buffer.from(payloadB64, 'utf8'), pubKeyObj, sigBuf);
    if (!verified) return { valid: false, reason: 'INVALID_SIGNATURE' };
    return {
      valid: true,
      certType: envelope.certType,
      kid: envelope.kid,
      keyStatus: keyRec.status || 'UNKNOWN',
      issuedAt: envelope.issuedAt,
      payload: envelope.payload,
      digestSha256: sha256Hex(canonicalize(envelope)),
    };
  } catch {
    return { valid: false, reason: 'VERIFICATION_ERROR' };
  }
}

function appendAuditEvent(state, action, actor, details = {}) {
  if (!Array.isArray(state.auditLog)) state.auditLog = [];
  const prev = state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1] : null;
  const prevHash = prev ? prev.hash : '0'.repeat(64);
  const seq = prev ? prev.seq + 1 : 1;
  const entryCore = {
    seq,
    id: randomId('aud'),
    timestamp: new Date().toISOString(),
    action: String(action),
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    actorName: actor ? actor.name : 'System',
    details,
    prevHash,
  };
  const hash = sha256Hex(canonicalize(entryCore));
  const fullEntry = { ...entryCore, hash };
  state.auditLog.push(fullEntry);
  if (state.auditLog.length > 2000) {
    state.auditLog = state.auditLog.slice(-2000);
  }
  return fullEntry;
}

function verifyAuditChain(auditLog) {
  if (!Array.isArray(auditLog) || auditLog.length === 0) {
    return { valid: true, count: 0, headHash: '0'.repeat(64) };
  }
  let expectedPrev = auditLog[0].seq === 1 ? '0'.repeat(64) : auditLog[0].prevHash;
  for (let i = 0; i < auditLog.length; i += 1) {
    const item = auditLog[i];
    if (i > 0 && item.prevHash !== auditLog[i - 1].hash) {
      return { valid: false, count: auditLog.length, brokenAtSeq: item.seq, reason: 'PREV_HASH_MISMATCH' };
    }
    if (i === 0 && item.prevHash !== expectedPrev) {
      return { valid: false, count: auditLog.length, brokenAtSeq: item.seq, reason: 'GENESIS_MISMATCH' };
    }
    const { hash, ...core } = item;
    const recomputed = sha256Hex(canonicalize(core));
    if (recomputed !== hash) {
      return { valid: false, count: auditLog.length, brokenAtSeq: item.seq, reason: 'ENTRY_HASH_TAMPERED' };
    }
  }
  return {
    valid: true,
    count: auditLog.length,
    headHash: auditLog[auditLog.length - 1].hash,
    firstSeq: auditLog[0].seq,
    lastSeq: auditLog[auditLog.length - 1].seq,
  };
}

function authenticateRequest(req, state) {
  const headerKey = req.headers['x-api-key'];
  const authHeader = req.headers.authorization;
  let token = '';
  if (typeof headerKey === 'string' && headerKey.trim()) {
    token = headerKey.trim();
  } else if (typeof authHeader === 'string' && authHeader.toLowerCase().startsWith('bearer ')) {
    token = authHeader.slice(7).trim();
  }
  if (!token) return null;

  for (const user of state.users || []) {
    if (!user.active) continue;
    if (user.apiKey && constantTimeStringEqual(token, user.apiKey)) {
      return {
        id: user.id,
        name: user.name,
        email: user.email,
        role: user.role,
        esigPinHash: user.esigPinHash,
      };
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

function requirePermission(actor, permission) {
  if (!actor) {
    const err = new Error('Authentication required (X-API-Key or Bearer token)');
    err.status = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  if (!hasPermission(actor, permission)) {
    const err = new Error(`Role "${actor.role}" lacks required permission "${permission}"`);
    err.status = 403;
    err.code = 'FORBIDDEN';
    throw err;
  }
}

function requireTwoFactorEsig(actor, pin, reason) {
  if (!actor || !actor.esigPinHash) {
    const err = new Error('2FA e-Signature PIN is not configured for this operator');
    err.status = 403;
    err.code = 'ESIG_NOT_CONFIGURED';
    throw err;
  }
  if (!pin || !verifySecretPin(String(pin), actor.esigPinHash)) {
    const err = new Error('Invalid 2FA e-Signature PIN');
    err.status = 403;
    err.code = 'ESIG_VERIFICATION_FAILED';
    throw err;
  }
  if (!reason || String(reason).trim().length < 8) {
    const err = new Error('2FA e-Signature requires an explicit justification (>= 8 chars)');
    err.status = 400;
    err.code = 'ESIG_REASON_REQUIRED';
    throw err;
  }
  return {
    verified: true,
    signedBy: actor.id,
    signedByRole: actor.role,
    signedAt: new Date().toISOString(),
    reason: String(reason).trim(),
  };
}

function isPrivateOrBlockedIp(ip) {
  const cleaned = String(ip || '').replace(/^\[|\]$/g, '').toLowerCase();
  if (net.isIPv4(cleaned)) {
    const octets = cleaned.split('.').map(Number);
    const [a, b] = octets;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(cleaned)) {
    if (cleaned === '::1' || cleaned === '::') return true;
    if (cleaned.startsWith('fc') || cleaned.startsWith('fd')) return true;
    if (cleaned.startsWith('fe80:') || cleaned.startsWith('fe8') || cleaned.startsWith('fe9') || cleaned.startsWith('fea') || cleaned.startsWith('feb')) {
      return true;
    }
    if (cleaned.startsWith('::ffff:')) {
      const mapped = cleaned.slice(7);
      if (net.isIPv4(mapped)) return isPrivateOrBlockedIp(mapped);
    }
    return false;
  }
  return false;
}

function validateWebhookUrl(rawUrl, options = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    const err = new Error('Invalid webhook URL');
    err.status = 400;
    err.code = 'INVALID_WEBHOOK_URL';
    throw err;
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    const err = new Error('Webhook URL must use http or https protocol');
    err.status = 400;
    err.code = 'SSRF_PROTOCOL_BLOCKED';
    throw err;
  }
  const hostname = parsed.hostname.toLowerCase();
  const allowLoopback = Boolean(options.allowLoopback);
  const blockedHosts = new Set([
    'localhost',
    'localhost.localdomain',
    'metadata.google.internal',
    'metadata.azure.internal',
    '169.254.169.254',
    '0.0.0.0',
    '[::1]',
    '::1',
  ]);
  if (!allowLoopback) {
    if (blockedHosts.has(hostname) || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
      const err = new Error(`Webhook host "${hostname}" blocked by SSRF policy`);
      err.status = 400;
      err.code = 'SSRF_BLOCKED';
      throw err;
    }
    if (net.isIP(hostname.replace(/^\[|\]$/g, '')) && isPrivateOrBlockedIp(hostname)) {
      const err = new Error(`Webhook IP "${hostname}" blocked by SSRF private-range policy`);
      err.status = 400;
      err.code = 'SSRF_BLOCKED';
      throw err;
    }
  } else {
    const stripped = hostname.replace(/^\[|\]$/g, '');
    if (stripped === '169.254.169.254' || hostname === 'metadata.google.internal') {
      const err = new Error('Cloud metadata endpoint is always blocked');
      err.status = 400;
      err.code = 'SSRF_BLOCKED';
      throw err;
    }
  }
  return parsed.toString();
}

function sanitizeHostHeader(rawHost, fallback = 'localhost:4158') {
  const candidate = String(rawHost || '').trim();
  if (/^[a-zA-Z0-9.-]+(:\d{1,5})?$/.test(candidate) && candidate.length <= 120) {
    return candidate;
  }
  return fallback;
}

function escapeHtml(str) {
  return String(str == null ? '' : str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function neutralizeCsvCell(value) {
  const s = String(value == null ? '' : value);
  const neutralized = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  if (/[",\n\r]/.test(neutralized)) {
    return `"${neutralized.replace(/"/g, '""')}"`;
  }
  return neutralized;
}

function verifyPortalToken(state, rawToken) {
  if (!rawToken || typeof rawToken !== 'string') return null;
  const now = Date.now();
  for (const pt of state.portalTokens || []) {
    if (!pt.active) continue;
    if (pt.expiresAt && new Date(pt.expiresAt).getTime() <= now) continue;
    if (constantTimeStringEqual(rawToken, pt.token)) {
      return pt;
    }
  }
  return null;
}

function createPortalToken(state, input, actor) {
  const token = `dcpt_${crypto.randomBytes(18).toString('hex')}`;
  const days = Number.isFinite(Number(input.expiresInDays)) ? Math.max(1, Math.min(365, Number(input.expiresInDays))) : 90;
  const rec = {
    id: randomId('ptok'),
    token,
    label: String(input.label || 'Hyperscale Tenant / EU Regulator Assurance Portal').trim(),
    audience: String(input.audience || 'HYPERSCALE_TENANT').toUpperCase(),
    facilityId: input.facilityId ? String(input.facilityId) : null,
    active: true,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + days * 86400000).toISOString(),
  };
  if (!Array.isArray(state.portalTokens)) state.portalTokens = [];
  state.portalTokens.unshift(rec);
  return rec;
}

module.exports = {
  ROLE_PERMISSIONS,
  assertNoPrototypePollution,
  canonicalize,
  sha256Hex,
  base64UrlEncode,
  base64UrlDecode,
  randomId,
  constantTimeStringEqual,
  hashSecretPin,
  verifySecretPin,
  generateSigningKeyRecord,
  ensureSigningKeys,
  rotateSigningKey,
  getJwksDocument,
  signCertificate,
  verifyCertificateToken,
  appendAuditEvent,
  verifyAuditChain,
  authenticateRequest,
  hasPermission,
  requirePermission,
  requireTwoFactorEsig,
  isPrivateOrBlockedIp,
  validateWebhookUrl,
  sanitizeHostHeader,
  escapeHtml,
  neutralizeCsvCell,
  verifyPortalToken,
  createPortalToken,
};
