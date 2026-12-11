'use strict';

const crypto = require('node:crypto');
const net = require('node:net');

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const KEY_PREFIX_TO_ROLE = {
  cf_adm_: 'admin',
  cf_pki_: 'pki_lead',
  cf_sec_: 'secops',
  cf_sre_: 'sre_owner',
  cf_aud_: 'auditor',
  cf_obs_: 'observer'
};

const ROLE_TO_PREFIX = {
  admin: 'cf_adm_',
  pki_lead: 'cf_pki_',
  secops: 'cf_sec_',
  sre_owner: 'cf_sre_',
  auditor: 'cf_aud_',
  observer: 'cf_obs_'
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
  if (depth > 20) return null;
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

function generateApiKey(role = 'pki_lead') {
  const prefix = ROLE_TO_PREFIX[role] || 'cf_pki_';
  const raw = `${prefix}${crypto.randomBytes(20).toString('hex')}`;
  return {
    raw,
    prefix: raw.slice(0, 15),
    hash: sha256Hex(raw),
    role: KEY_PREFIX_TO_ROLE[prefix] || role
  };
}

function signToken(payload, secret, ttlSeconds = 86400 * 30, typ = 'CFPP1') {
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

function generateEd25519Keypair(kid = randomId('cfk')) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const publicJwk = publicKey.export({ format: 'jwk' });
  return {
    kid,
    alg: 'EdDSA',
    kty: 'OKP',
    crv: 'Ed25519',
    x: publicJwk.x,
    use: 'sig',
    publicPem,
    privatePem,
    createdAt: new Date().toISOString()
  };
}

function signEd25519Certificate(payload, keypair, typ = 'CFRC1') {
  const header = { alg: 'EdDSA', typ, kid: keypair.kid };
  const headerB64 = Buffer.from(JSON.stringify(header)).toString('base64url');
  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, 'utf8');
  const privateKeyObj = crypto.createPrivateKey(keypair.privatePem);
  const sigB64 = crypto.sign(null, signingInput, privateKeyObj).toString('base64url');
  const cert = `${headerB64}.${payloadB64}.${sigB64}`;
  return {
    certificate: cert,
    kid: keypair.kid,
    typ,
    fingerprint: sha256Hex(cert).slice(0, 24)
  };
}

function verifyEd25519Certificate(certString, jwksKeys, expectedTyp = null) {
  if (!certString || typeof certString !== 'string') {
    return { valid: false, error: 'Missing certificate string' };
  }
  const parts = certString.split('.');
  if (parts.length !== 3) {
    return { valid: false, error: 'Malformed certificate structure' };
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, error: 'Invalid certificate base64url JSON' };
  }
  if (!header || header.alg !== 'EdDSA') {
    return { valid: false, error: 'Unsupported certificate algorithm' };
  }
  if (expectedTyp && header.typ !== expectedTyp) {
    return { valid: false, error: `Unexpected certificate type: ${header.typ}` };
  }
  const keys = Array.isArray(jwksKeys) ? jwksKeys : (jwksKeys && Array.isArray(jwksKeys.keys) ? jwksKeys.keys : []);
  const matched = keys.find((k) => k.kid === header.kid);
  if (!matched) {
    return { valid: false, error: `Unknown signing key id: ${header.kid}` };
  }
  let publicKeyObj;
  try {
    if (matched.publicPem) {
      publicKeyObj = crypto.createPublicKey(matched.publicPem);
    } else {
      publicKeyObj = crypto.createPublicKey({
        key: { kty: matched.kty || 'OKP', crv: matched.crv || 'Ed25519', x: matched.x },
        format: 'jwk'
      });
    }
  } catch (err) {
    return { valid: false, error: `Invalid public key: ${err.message}` };
  }
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, 'utf8');
  const sigBuf = Buffer.from(sigB64, 'base64url');
  const verified = crypto.verify(null, signingInput, publicKeyObj, sigBuf);
  if (!verified) {
    return { valid: false, error: 'Ed25519 signature verification failed' };
  }
  return { valid: true, header, payload, kid: header.kid, typ: header.typ };
}

function generateVaultKey(kid = randomId('cfv')) {
  return {
    kid,
    keyHex: crypto.randomBytes(32).toString('hex'),
    createdAt: new Date().toISOString()
  };
}

function encryptVaultBlob(plaintext, vaultKey, aadContext) {
  const keyBuf = Buffer.from(vaultKey.keyHex, 'hex');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv);
  cipher.setAAD(Buffer.from(String(aadContext), 'utf8'));
  const encrypted = Buffer.concat([cipher.update(String(plaintext ?? ''), 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    kid: vaultKey.kid,
    alg: 'AES-256-GCM',
    ivB64: iv.toString('base64'),
    tagB64: authTag.toString('base64'),
    ciphertextB64: encrypted.toString('base64'),
    aadHash: sha256Hex(String(aadContext)).slice(0, 16)
  };
}

function decryptVaultBlob(envelope, vaultKeys, aadContext) {
  if (!envelope || !envelope.kid) {
    throw new Error('Invalid encrypted envelope');
  }
  const matched = (vaultKeys || []).find((k) => k.kid === envelope.kid);
  if (!matched) {
    throw new Error(`Vault key not found: ${envelope.kid}`);
  }
  const keyBuf = Buffer.from(matched.keyHex, 'hex');
  const iv = Buffer.from(envelope.ivB64, 'base64');
  const tag = Buffer.from(envelope.tagB64, 'base64');
  const ciphertext = Buffer.from(envelope.ciphertextB64, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, iv);
  decipher.setAAD(Buffer.from(String(aadContext), 'utf8'));
  decipher.setAuthTag(tag);
  const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return plain.toString('utf8');
}

function isPrivateOrBlockedIpv4(ip) {
  const parts = ip.split('.').map((p) => Number(p));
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

function isLoopbackHost(hostname) {
  const lower = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (lower === 'localhost' || lower === '127.0.0.1' || lower === '::1') return true;
  if (lower.startsWith('127.')) return true;
  if (lower === '::ffff:127.0.0.1' || lower === '::ffff:7f00:1') return true;
  return false;
}

function assertSafeHost(rawHost, options = {}) {
  const allowLoopback = Boolean(options.allowLoopback);
  const host = String(rawHost || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) {
    throw new Error('SSRF_BLOCKED: Missing hostname');
  }
  if (allowLoopback && isLoopbackHost(host)) {
    return host;
  }
  const blockedNames = new Set([
    'localhost',
    'metadata.google.internal',
    'metadata',
    'instance-data',
    '169.254.169.254',
    '100.100.100.200'
  ]);
  if (blockedNames.has(host) || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error(`SSRF_BLOCKED: Forbidden internal/metadata host "${host}"`);
  }
  const ipVersion = net.isIP(host);
  if (ipVersion === 4) {
    if (isPrivateOrBlockedIpv4(host)) {
      throw new Error(`SSRF_BLOCKED: Private or reserved IPv4 address "${host}"`);
    }
  } else if (ipVersion === 6) {
    if (host === '::' || host === '::1' || host.startsWith('fe80:') || host.startsWith('fc') || host.startsWith('fd')) {
      throw new Error(`SSRF_BLOCKED: Private or link-local IPv6 address "${host}"`);
    }
    const mappedV4 = host.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
    if (mappedV4 && isPrivateOrBlockedIpv4(mappedV4[1])) {
      throw new Error(`SSRF_BLOCKED: IPv4-mapped private address "${host}"`);
    }
    const mappedHex = host.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
    if (mappedHex) {
      const hi = parseInt(mappedHex[1], 16);
      const lo = parseInt(mappedHex[2], 16);
      const v4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
      if (isPrivateOrBlockedIpv4(v4)) {
        throw new Error(`SSRF_BLOCKED: IPv4-mapped hex private address "${host}"`);
      }
    }
  }
  return host;
}

function assertSafeWebhookUrl(rawUrl, options = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl));
  } catch {
    throw new Error('SSRF_BLOCKED: Invalid webhook URL');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('SSRF_BLOCKED: Only http and https protocols are allowed');
  }
  if (parsed.username || parsed.password) {
    throw new Error('SSRF_BLOCKED: Embedded credentials in URL are forbidden');
  }
  assertSafeHost(parsed.hostname, options);
  return parsed.toString();
}

function appendAudit(state, action, actor, targetType, targetId, details = {}) {
  if (!Array.isArray(state.auditLog)) state.auditLog = [];
  const prevHash = state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1].hash : 'GENESIS';
  const entry = {
    seq: state.auditLog.length + 1,
    id: randomId('aud'),
    ts: new Date().toISOString(),
    action: String(action),
    actor: String(actor || 'system'),
    targetType: String(targetType || 'system'),
    targetId: String(targetId || ''),
    details: sanitizeObject(details),
    prevHash
  };
  const canonical = JSON.stringify({
    seq: entry.seq,
    id: entry.id,
    ts: entry.ts,
    action: entry.action,
    actor: entry.actor,
    targetType: entry.targetType,
    targetId: entry.targetId,
    details: entry.details,
    prevHash: entry.prevHash
  });
  entry.hash = sha256Hex(canonical);
  state.auditLog.push(entry);
  return entry;
}

function verifyAuditChain(auditLog = []) {
  let prevHash = 'GENESIS';
  for (let i = 0; i < auditLog.length; i += 1) {
    const entry = auditLog[i];
    if (entry.seq !== i + 1) {
      return { valid: false, checked: i + 1, brokenAtSeq: entry.seq, reason: 'Sequence mismatch' };
    }
    if (entry.prevHash !== prevHash) {
      return { valid: false, checked: i + 1, brokenAtSeq: entry.seq, reason: 'Previous hash mismatch' };
    }
    const canonical = JSON.stringify({
      seq: entry.seq,
      id: entry.id,
      ts: entry.ts,
      action: entry.action,
      actor: entry.actor,
      targetType: entry.targetType,
      targetId: entry.targetId,
      details: entry.details,
      prevHash: entry.prevHash
    });
    const expected = sha256Hex(canonical);
    if (!timingSafeEqualStr(entry.hash, expected)) {
      return { valid: false, checked: i + 1, brokenAtSeq: entry.seq, reason: 'Entry hash tamper detected' };
    }
    prevHash = entry.hash;
  }
  return {
    valid: true,
    checked: auditLog.length,
    headHash: prevHash
  };
}

module.exports = {
  KEY_PREFIX_TO_ROLE,
  ROLE_TO_PREFIX,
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
  signEd25519Certificate,
  verifyEd25519Certificate,
  generateVaultKey,
  encryptVaultBlob,
  decryptVaultBlob,
  assertSafeHost,
  assertSafeWebhookUrl,
  appendAudit,
  verifyAuditChain
};
