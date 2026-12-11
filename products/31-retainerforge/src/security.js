'use strict';

const crypto = require('node:crypto');
const net = require('node:net');

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const KEY_PREFIX_TO_ROLE = {
  rfg_adm_: 'admin',
  rfg_pm_: 'delivery_pm',
  rfg_tm_: 'team_member',
  rfg_pub_: 'public_portal',
  rfg_obs_: 'observer'
};

function randomId(prefix = 'id') {
  return `${prefix}_${crypto.randomBytes(8).toString('hex')}`;
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value ?? '')).digest('hex');
}

function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function sanitizeObject(input, depth = 0) {
  if (depth > 14) return null;
  if (input === null || input === undefined) return input;
  if (typeof input !== 'object') return input;
  if (Array.isArray(input)) {
    return input.map((item) => sanitizeObject(item, depth + 1));
  }
  const out = {};
  for (const [k, v] of Object.entries(input)) {
    if (FORBIDDEN_KEYS.has(k)) continue;
    out[k] = sanitizeObject(v, depth + 1);
  }
  return out;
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
  let str = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  const escaped = str.replace(/"/g, '""');
  return `"${escaped}"`;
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
  const derivedHex = crypto.scryptSync(String(pin ?? ''), salt, 32).toString('hex');
  return timingSafeEqualStr(derivedHex, expectedHex);
}

function generateApiKey(role = 'delivery_pm') {
  const prefixMap = {
    admin: 'rfg_adm_',
    delivery_pm: 'rfg_pm_',
    team_member: 'rfg_tm_',
    public_portal: 'rfg_pub_',
    observer: 'rfg_obs_'
  };
  const prefix = prefixMap[role] || 'rfg_pm_';
  const raw = `${prefix}${crypto.randomBytes(20).toString('hex')}`;
  return {
    raw,
    prefix: raw.slice(0, 15),
    hash: sha256Hex(raw),
    role: KEY_PREFIX_TO_ROLE[prefix] || role
  };
}

function signToken(payload, secret, ttlSeconds = 86400 * 30, typ = 'RFCP1') {
  const nowSec = Math.floor(Date.now() / 1000);
  const fullPayload = {
    ...payload,
    jti: payload.jti || randomId('jti'),
    iat: nowSec,
    exp: nowSec + Math.max(60, Number(ttlSeconds) || 3600)
  };
  const headerB64 = Buffer.from(JSON.stringify({ alg: 'HS256', typ })).toString('base64url');
  const payloadB64 = Buffer.from(JSON.stringify(fullPayload)).toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(`${headerB64}.${payloadB64}`).digest('base64url');
  return {
    token: `${headerB64}.${payloadB64}.${sig}`,
    payload: fullPayload
  };
}

function verifyToken(token, secret, revokedJtis = [], expectedTyp = null) {
  if (!token || typeof token !== 'string') {
    return { valid: false, code: 'TOKEN_MISSING', error: 'Missing token' };
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    return { valid: false, code: 'TOKEN_INVALID', error: 'Malformed token' };
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, code: 'TOKEN_INVALID', error: 'Invalid token encoding' };
  }
  if (!header || header.alg !== 'HS256') {
    return { valid: false, code: 'TOKEN_INVALID', error: 'Unsupported token algorithm' };
  }
  if (expectedTyp && header.typ !== expectedTyp) {
    return { valid: false, code: 'TOKEN_TYPE_MISMATCH', error: 'Invalid token type' };
  }
  const expectedSig = crypto.createHmac('sha256', secret).update(`${headerB64}.${payloadB64}`).digest('base64url');
  if (!timingSafeEqualStr(sigB64, expectedSig)) {
    return { valid: false, code: 'TOKEN_INVALID', error: 'Invalid token signature' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (payload.exp && nowSec > payload.exp) {
    return { valid: false, code: 'TOKEN_EXPIRED', error: 'Token expired' };
  }
  if (payload.jti && Array.isArray(revokedJtis) && revokedJtis.includes(payload.jti)) {
    return { valid: false, code: 'TOKEN_REVOKED', error: 'Token has been revoked' };
  }
  return { valid: true, header, payload };
}

function generateEd25519Keypair(kid = randomId('rfk')) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const publicJwk = publicKey.export({ format: 'jwk' });
  return {
    kid,
    alg: 'EdDSA',
    kty: 'OKP',
    crv: 'Ed25519',
    status: 'active',
    createdAt: new Date().toISOString(),
    publicPem,
    privatePem,
    publicJwk: { ...publicJwk, kid, alg: 'EdDSA', use: 'sig' },
    fingerprint: sha256Hex(publicPem).slice(0, 16)
  };
}

function canonicalJson(value) {
  if (value === null || value === undefined || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

const VALID_CERT_TYPES = new Set(['RFOAC1', 'RFMSC1']);

function signCertificate(claims, keyRecord, typ = 'RFOAC1') {
  if (!VALID_CERT_TYPES.has(typ)) {
    throw Object.assign(new Error(`Unsupported certificate type: ${typ}`), { statusCode: 400, code: 'INVALID_CERT_TYPE' });
  }
  const header = { alg: 'EdDSA', typ, kid: keyRecord.kid };
  const body = sanitizeObject(claims);
  const headerB64 = Buffer.from(canonicalJson(header), 'utf8').toString('base64url');
  const payloadB64 = Buffer.from(canonicalJson(body), 'utf8').toString('base64url');
  const signingInput = `${headerB64}.${payloadB64}`;
  const signature = crypto.sign(null, Buffer.from(signingInput, 'utf8'), keyRecord.privatePem).toString('base64url');
  const certificate = `${signingInput}.${signature}`;
  return {
    format: typ,
    kid: keyRecord.kid,
    fingerprint: keyRecord.fingerprint,
    certificate,
    contentHash: sha256Hex(signingInput),
    claims: body
  };
}

function verifyCertificate(certificate, keyRecords = [], expectedTyp = null) {
  if (!certificate || typeof certificate !== 'string') {
    return { valid: false, reason: 'MISSING_CERTIFICATE' };
  }
  const parts = certificate.split('.');
  if (parts.length !== 3) {
    return { valid: false, reason: 'MALFORMED_CERTIFICATE' };
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header;
  let claims;
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    claims = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, reason: 'INVALID_ENCODING' };
  }
  if (!header || header.alg !== 'EdDSA' || !VALID_CERT_TYPES.has(header.typ) || !header.kid) {
    return { valid: false, reason: 'UNSUPPORTED_HEADER' };
  }
  if (expectedTyp && header.typ !== expectedTyp) {
    return { valid: false, reason: 'CERT_TYPE_MISMATCH', expectedTyp, actualTyp: header.typ };
  }
  const key = keyRecords.find((k) => k.kid === header.kid);
  if (!key) {
    return { valid: false, reason: 'UNKNOWN_KEY_ID', kid: header.kid };
  }
  let publicKeyObj;
  try {
    if (key.publicPem) {
      publicKeyObj = crypto.createPublicKey(key.publicPem);
    } else if (key.x && key.kty === 'OKP') {
      publicKeyObj = crypto.createPublicKey({ key, format: 'jwk' });
    } else if (key.publicJwk) {
      publicKeyObj = crypto.createPublicKey({ key: key.publicJwk, format: 'jwk' });
    } else {
      return { valid: false, reason: 'MISSING_PUBLIC_KEY' };
    }
  } catch {
    return { valid: false, reason: 'INVALID_PUBLIC_KEY' };
  }
  const signingInput = `${headerB64}.${payloadB64}`;
  const sigBuf = Buffer.from(sigB64, 'base64url');
  const verified = crypto.verify(null, Buffer.from(signingInput, 'utf8'), publicKeyObj, sigBuf);
  if (!verified) {
    return { valid: false, reason: 'SIGNATURE_INVALID', kid: header.kid };
  }
  return {
    valid: true,
    format: header.typ,
    kid: header.kid,
    header,
    claims,
    contentHash: sha256Hex(signingInput)
  };
}

function isPrivateIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function isBlockedHostname(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return true;
  if (
    h === 'localhost' ||
    h.endsWith('.localhost') ||
    h.endsWith('.local') ||
    h.endsWith('.internal') ||
    h === 'metadata.google.internal' ||
    h === 'metadata'
  ) {
    return true;
  }
  const ipVer = net.isIP(h);
  if (ipVer === 4) {
    return isPrivateIpv4(h);
  }
  if (ipVer === 6) {
    if (h === '::1' || h === '::') return true;
    if (h.startsWith('fe80:') || h.startsWith('fc') || h.startsWith('fd')) return true;
    const mapped = h.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
    if (mapped) return isPrivateIpv4(mapped[1]);
    const mappedHex = h.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
    if (mappedHex) {
      const hi = parseInt(mappedHex[1], 16);
      const lo = parseInt(mappedHex[2], 16);
      const ipv4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
      return isPrivateIpv4(ipv4);
    }
    return false;
  }
  return false;
}

function assertSafeWebhookUrl(rawUrl, options = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl));
  } catch {
    throw Object.assign(new Error('Invalid webhook URL'), { statusCode: 400, code: 'INVALID_URL' });
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw Object.assign(new Error('Webhook URL must use http or https'), { statusCode: 400, code: 'INVALID_URL_SCHEME' });
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const allowLoopback = Boolean(options.allowLoopback || options.allowLocalhostWebhooks);
  if (allowLoopback && (host === '127.0.0.1' || host === 'localhost' || host === '::1')) {
    return parsed.toString();
  }
  if (isBlockedHostname(host)) {
    throw Object.assign(
      new Error(`SSRF Guard blocked private/metadata destination: ${host}`),
      { statusCode: 400, code: 'SSRF_BLOCKED' }
    );
  }
  return parsed.toString();
}

function canonicalAuditPayload(entry) {
  return JSON.stringify({
    seq: entry.seq,
    id: entry.id,
    ts: entry.ts,
    workspaceId: entry.workspaceId,
    actor: entry.actor,
    action: entry.action,
    resourceType: entry.resourceType,
    resourceId: entry.resourceId,
    details: entry.details,
    prevHash: entry.prevHash
  });
}

function appendAudit(state, { workspaceId, actor, action, resourceType, resourceId, details = {} }) {
  if (!Array.isArray(state.auditLog)) state.auditLog = [];
  const prev = state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1] : null;
  const entry = {
    seq: prev ? prev.seq + 1 : 1,
    id: randomId('aud'),
    ts: new Date().toISOString(),
    workspaceId: workspaceId || null,
    actor: actor || 'system',
    action,
    resourceType: resourceType || 'system',
    resourceId: resourceId || null,
    details: sanitizeObject(details),
    prevHash: prev ? prev.hash : 'GENESIS'
  };
  entry.hash = sha256Hex(canonicalAuditPayload(entry));
  state.auditLog.push(entry);
  return entry;
}

function verifyAuditChain(auditLog = []) {
  let prevHash = 'GENESIS';
  for (let i = 0; i < auditLog.length; i += 1) {
    const entry = auditLog[i];
    if (entry.seq !== i + 1) {
      return { valid: false, checked: i + 1, brokenAtSeq: entry.seq, reason: 'SEQUENCE_GAP_OR_REORDER' };
    }
    if (entry.prevHash !== prevHash) {
      return { valid: false, checked: i + 1, brokenAtSeq: entry.seq, reason: 'PREV_HASH_MISMATCH' };
    }
    const expected = sha256Hex(canonicalAuditPayload(entry));
    if (entry.hash !== expected) {
      return { valid: false, checked: i + 1, brokenAtSeq: entry.seq, reason: 'ENTRY_HASH_TAMPERED' };
    }
    prevHash = entry.hash;
  }
  return {
    valid: true,
    checked: auditLog.length,
    headHash: prevHash
  };
}

function formatCents(cents, currency = 'USD') {
  const num = Number(cents || 0) / 100;
  const sign = num < 0 ? '-' : '';
  const abs = Math.abs(num).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  const sym = currency === 'EUR' ? '€' : currency === 'GBP' ? '£' : '$';
  return `${sign}${sym}${abs}`;
}

function formatMinutes(minutes) {
  const m = Math.round(Number(minutes || 0));
  const sign = m < 0 ? '-' : '';
  const abs = Math.abs(m);
  const hrs = Math.floor(abs / 60);
  const rem = abs % 60;
  return `${sign}${hrs}h ${String(rem).padStart(2, '0')}m`;
}

function minutesToHours(minutes) {
  return Math.round((Number(minutes || 0) / 60) * 100) / 100;
}

function slugify(str) {
  return String(str || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64) || randomId('slug');
}

module.exports = {
  KEY_PREFIX_TO_ROLE,
  VALID_CERT_TYPES,
  randomId,
  sha256Hex,
  timingSafeEqualStr,
  sanitizeObject,
  escapeHtml,
  csvSafeCell,
  hashPin,
  verifyPin,
  generateApiKey,
  signToken,
  verifyToken,
  generateEd25519Keypair,
  canonicalJson,
  signCertificate,
  verifyCertificate,
  assertSafeWebhookUrl,
  isBlockedHostname,
  appendAudit,
  verifyAuditChain,
  formatCents,
  formatMinutes,
  minutesToHours,
  slugify
};
