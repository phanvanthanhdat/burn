import crypto from 'node:crypto';
import net from 'node:net';

export const TOKEN_ROLES = Object.freeze({
  ADMIN: 'admin',
  INGEST: 'ingest',
  AGENT: 'agent',
  OBSERVER: 'observer'
});

const ROLE_PREFIX = Object.freeze({
  [TOKEN_ROLES.ADMIN]: 'fv_adm_',
  [TOKEN_ROLES.INGEST]: 'fv_ing_',
  [TOKEN_ROLES.AGENT]: 'fv_agt_',
  [TOKEN_ROLES.OBSERVER]: 'fv_obs_'
});

export function randomId(prefix, bytes = 8) {
  return `${prefix}_${crypto.randomBytes(bytes).toString('hex')}`;
}

export function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value ?? ''), 'utf8').digest('hex');
}

export function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a ?? ''), 'utf8');
  const bufB = Buffer.from(String(b ?? ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function deriveKey32(secret, context = 'formvault-kek-v1') {
  return crypto.createHash('sha256').update(`${context}:${String(secret || '')}`, 'utf8').digest();
}

// ---------------------------------------------------------------------------
// AES-256-GCM Envelope Encryption with AAD Binding & Zero-Downtime Key Ring
// ---------------------------------------------------------------------------
function wrapRawKey(rawKeyBuf, masterSecret, keyId) {
  const kek = deriveKey32(masterSecret, 'formvault-vault-kek-v1');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', kek, iv);
  cipher.setAAD(Buffer.from(`fv-dek:${keyId}`, 'utf8'));
  const enc = Buffer.concat([cipher.update(rawKeyBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${enc.toString('base64url')}`;
}

function unwrapRawKey(wrapped, masterSecret, keyId) {
  const parts = String(wrapped || '').split('.');
  if (parts.length !== 3) throw new Error('Corrupted wrapped vault key');
  const kek = deriveKey32(masterSecret, 'formvault-vault-kek-v1');
  const iv = Buffer.from(parts[0], 'base64url');
  const tag = Buffer.from(parts[1], 'base64url');
  const enc = Buffer.from(parts[2], 'base64url');
  const decipher = crypto.createDecipheriv('aes-256-gcm', kek, iv);
  decipher.setAAD(Buffer.from(`fv-dek:${keyId}`, 'utf8'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(enc), decipher.final()]);
}

export function ensureVaultKeyRing(state, masterSecret) {
  if (!Array.isArray(state.vaultKeys)) state.vaultKeys = [];
  if (state.vaultKeys.length === 0) {
    const keyId = `vk_${crypto.randomBytes(6).toString('hex')}`;
    const rawKey = crypto.randomBytes(32);
    const fingerprint = sha256Hex(rawKey.toString('hex')).slice(0, 16);
    state.vaultKeys.push({
      keyId,
      version: 1,
      status: 'active',
      algorithm: 'AES-256-GCM',
      fingerprint,
      wrappedKey: wrapRawKey(rawKey, masterSecret, keyId),
      createdAt: new Date().toISOString(),
      retiredAt: null
    });
  }
  return state.vaultKeys;
}

export function getActiveVaultKey(state, masterSecret) {
  ensureVaultKeyRing(state, masterSecret);
  const active = state.vaultKeys.find((k) => k.status === 'active') || state.vaultKeys[0];
  return {
    record: active,
    rawKey: unwrapRawKey(active.wrappedKey, masterSecret, active.keyId)
  };
}

export function rotateVaultKey(state, masterSecret) {
  ensureVaultKeyRing(state, masterSecret);
  const now = new Date().toISOString();
  let maxVer = 0;
  for (const k of state.vaultKeys) {
    if (k.version > maxVer) maxVer = k.version;
    if (k.status === 'active') {
      k.status = 'retired';
      k.retiredAt = now;
    }
  }
  const keyId = `vk_${crypto.randomBytes(6).toString('hex')}`;
  const rawKey = crypto.randomBytes(32);
  const fingerprint = sha256Hex(rawKey.toString('hex')).slice(0, 16);
  const record = {
    keyId,
    version: maxVer + 1,
    status: 'active',
    algorithm: 'AES-256-GCM',
    fingerprint,
    wrappedKey: wrapRawKey(rawKey, masterSecret, keyId),
    createdAt: now,
    retiredAt: null
  };
  state.vaultKeys.unshift(record);
  return sanitizeVaultKeyRecord(record);
}

export function sanitizeVaultKeyRecord(record) {
  if (!record) return null;
  return {
    keyId: record.keyId,
    version: record.version,
    status: record.status,
    algorithm: record.algorithm,
    fingerprint: record.fingerprint,
    createdAt: record.createdAt,
    retiredAt: record.retiredAt
  };
}

export function encryptVaultValue(state, masterSecret, plaintext, aadContext) {
  const { record, rawKey } = getActiveVaultKey(state, masterSecret);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', rawKey, iv);
  cipher.setAAD(Buffer.from(String(aadContext), 'utf8'));
  const json = JSON.stringify(plaintext);
  const enc = Buffer.concat([cipher.update(json, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    v: 1,
    alg: 'AES-256-GCM',
    keyId: record.keyId,
    iv: iv.toString('base64url'),
    tag: tag.toString('base64url'),
    ct: enc.toString('base64url')
  };
}

export function decryptVaultValue(state, masterSecret, envelope, aadContext) {
  if (!envelope || typeof envelope !== 'object' || !envelope.keyId) {
    throw new Error('Invalid encrypted vault envelope');
  }
  const keyRec = (state.vaultKeys || []).find((k) => k.keyId === envelope.keyId);
  if (!keyRec) {
    throw new Error(`Vault key ${envelope.keyId} not found`);
  }
  const rawKey = unwrapRawKey(keyRec.wrappedKey, masterSecret, keyRec.keyId);
  const iv = Buffer.from(envelope.iv, 'base64url');
  const tag = Buffer.from(envelope.tag, 'base64url');
  const ct = Buffer.from(envelope.ct, 'base64url');
  const decipher = crypto.createDecipheriv('aes-256-gcm', rawKey, iv);
  decipher.setAAD(Buffer.from(String(aadContext), 'utf8'));
  decipher.setAuthTag(tag);
  const out = Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
  return JSON.parse(out);
}

export function encryptSecretString(plaintext, masterSecret, aad = 'formvault-secret') {
  const key = deriveKey32(masterSecret, 'formvault-secret-envelope-v1');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(String(aad), 'utf8'));
  const enc = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `enc1:${iv.toString('base64url')}.${tag.toString('base64url')}.${enc.toString('base64url')}`;
}

export function decryptSecretString(ciphertext, masterSecret, aad = 'formvault-secret') {
  const raw = String(ciphertext || '');
  if (!raw.startsWith('enc1:')) return raw;
  const parts = raw.slice(5).split('.');
  if (parts.length !== 3) throw new Error('Invalid encrypted secret format');
  const key = deriveKey32(masterSecret, 'formvault-secret-envelope-v1');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(parts[0], 'base64url'));
  decipher.setAAD(Buffer.from(String(aad), 'utf8'));
  decipher.setAuthTag(Buffer.from(parts[1], 'base64url'));
  return Buffer.concat([decipher.update(Buffer.from(parts[2], 'base64url')), decipher.final()]).toString('utf8');
}

// ---------------------------------------------------------------------------
// Salted Scrypt Access Code (PIN) Hashing for Client Lead Portal
// ---------------------------------------------------------------------------
export function hashAccessCode(code) {
  const clean = String(code ?? '').trim();
  if (clean.length < 4 || clean.length > 64) {
    const err = new Error('Access PIN must be between 4 and 64 characters');
    err.statusCode = 400;
    err.code = 'INVALID_ACCESS_PIN';
    throw err;
  }
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(clean, salt, 32).toString('hex');
  return `scrypt:${salt}:${derived}`;
}

export function verifyAccessCode(code, storedHash) {
  if (!storedHash || !String(storedHash).startsWith('scrypt:')) return false;
  const [, salt, expected] = String(storedHash).split(':');
  if (!salt || !expected) return false;
  const derived = crypto.scryptSync(String(code ?? '').trim(), salt, 32).toString('hex');
  return timingSafeEqualStr(derived, expected);
}

// ---------------------------------------------------------------------------
// Scoped RBAC API Tokens (Form-Pinned)
// ---------------------------------------------------------------------------
export function createApiToken({ name, role = TOKEN_ROLES.AGENT, allowedFormIds = null, expiresAt = null }) {
  if (!Object.values(TOKEN_ROLES).includes(role)) {
    const err = new Error(`Invalid token role: ${role}`);
    err.statusCode = 400;
    err.code = 'INVALID_ROLE';
    throw err;
  }
  const prefix = ROLE_PREFIX[role];
  const rawToken = `${prefix}${crypto.randomBytes(24).toString('base64url')}`;
  const record = {
    id: randomId('tok', 6),
    name: String(name || `${role}-token`).trim().slice(0, 80),
    role,
    prefix: rawToken.slice(0, 14),
    tokenHash: sha256Hex(rawToken),
    allowedFormIds: Array.isArray(allowedFormIds) && allowedFormIds.length > 0 ? [...new Set(allowedFormIds.map(String))] : null,
    status: 'active',
    createdAt: new Date().toISOString(),
    expiresAt: expiresAt || null,
    revokedAt: null,
    lastUsedAt: null
  };
  return { rawToken, record };
}

export function sanitizeTokenRecord(record) {
  if (!record) return null;
  return {
    id: record.id,
    name: record.name,
    role: record.role,
    prefix: record.prefix,
    allowedFormIds: record.allowedFormIds,
    status: record.status,
    createdAt: record.createdAt,
    expiresAt: record.expiresAt,
    revokedAt: record.revokedAt,
    lastUsedAt: record.lastUsedAt
  };
}

export function authenticateApiRequest(state, masterApiKey, suppliedKey) {
  const token = String(suppliedKey || '').trim();
  if (!token) return null;
  if (masterApiKey && timingSafeEqualStr(token, masterApiKey)) {
    return {
      isMaster: true,
      id: 'master',
      name: 'Master Admin Key',
      role: TOKEN_ROLES.ADMIN,
      allowedFormIds: null
    };
  }
  const hash = sha256Hex(token);
  const found = (state.apiTokens || []).find((t) => timingSafeEqualStr(t.tokenHash, hash));
  if (!found) return null;
  if (found.status !== 'active') return null;
  if (found.expiresAt && Date.parse(found.expiresAt) <= Date.now()) return null;
  found.lastUsedAt = new Date().toISOString();
  return {
    isMaster: false,
    id: found.id,
    name: found.name,
    role: found.role,
    allowedFormIds: found.allowedFormIds
  };
}

export function hasRole(auth, allowedRoles) {
  if (!auth) return false;
  if (auth.isMaster) return true;
  return allowedRoles.includes(auth.role);
}

export function enforceFormPinning(auth, formId) {
  if (!auth || auth.isMaster) return;
  if (Array.isArray(auth.allowedFormIds) && auth.allowedFormIds.length > 0) {
    if (!formId || !auth.allowedFormIds.includes(formId)) {
      const err = new Error('API token is not authorized for this form');
      err.statusCode = 403;
      err.code = 'FORM_SCOPE_FORBIDDEN';
      throw err;
    }
  }
}

// ---------------------------------------------------------------------------
// HMAC-SHA256 Signed Zero-Leakage Client Lead Portal Tokens + JTI Revocation
// ---------------------------------------------------------------------------
export function signPortalToken(payload, masterSecret, ttlSeconds = 7 * 86400) {
  const nowSec = Math.floor(Date.now() / 1000);
  const jti = randomId('pjti', 8);
  const body = {
    jti,
    formId: payload.formId,
    clientLabel: String(payload.clientLabel || 'Client Portal').slice(0, 80),
    canUpdateStatus: payload.canUpdateStatus !== false,
    canExportCsv: payload.canExportCsv !== false,
    pinHash: payload.pinHash || null,
    iat: nowSec,
    exp: nowSec + Math.max(60, Math.min(Number(ttlSeconds) || 7 * 86400, 90 * 86400))
  };
  const encoded = Buffer.from(JSON.stringify(body), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', deriveKey32(masterSecret, 'formvault-portal-hmac-v1'))
    .update(encoded)
    .digest('base64url');
  return {
    token: `${encoded}.${sig}`,
    jti,
    expiresAt: new Date(body.exp * 1000).toISOString(),
    requiresPin: Boolean(body.pinHash)
  };
}

export function verifyPortalToken(state, token, masterSecret) {
  const parts = String(token || '').split('.');
  if (parts.length !== 2) {
    const err = new Error('Malformed portal token');
    err.statusCode = 401;
    err.code = 'PORTAL_TOKEN_INVALID';
    throw err;
  }
  const [encoded, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', deriveKey32(masterSecret, 'formvault-portal-hmac-v1'))
    .update(encoded)
    .digest('base64url');
  if (!timingSafeEqualStr(sig, expectedSig)) {
    const err = new Error('Invalid portal token signature');
    err.statusCode = 401;
    err.code = 'PORTAL_TOKEN_INVALID';
    throw err;
  }
  let payload;
  try {
    payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  } catch {
    const err = new Error('Corrupted portal token payload');
    err.statusCode = 401;
    err.code = 'PORTAL_TOKEN_INVALID';
    throw err;
  }
  if (!payload.exp || payload.exp <= Math.floor(Date.now() / 1000)) {
    const err = new Error('Portal token has expired');
    err.statusCode = 401;
    err.code = 'PORTAL_TOKEN_EXPIRED';
    throw err;
  }
  const revoked = (state.revokedPortalJtis || []).some((r) => r.jti === payload.jti);
  if (revoked) {
    const err = new Error('Portal token has been revoked');
    err.statusCode = 401;
    err.code = 'PORTAL_TOKEN_REVOKED';
    throw err;
  }
  return payload;
}

export function revokePortalJti(state, jti, reason = 'manual_revoke') {
  if (!Array.isArray(state.revokedPortalJtis)) state.revokedPortalJtis = [];
  if (!state.revokedPortalJtis.some((r) => r.jti === jti)) {
    state.revokedPortalJtis.unshift({ jti, reason, revokedAt: new Date().toISOString() });
  }
}

// ---------------------------------------------------------------------------
// Signed Anti-Spam Timing Token (_fv_ts)
// ---------------------------------------------------------------------------
export function signRenderToken(formKey, masterSecret, issuedAtMs = Date.now()) {
  const payload = `${formKey}:${Math.floor(issuedAtMs)}`;
  const sig = crypto
    .createHmac('sha256', deriveKey32(masterSecret, 'formvault-render-ts-v1'))
    .update(payload)
    .digest('base64url')
    .slice(0, 22);
  return `${Buffer.from(payload, 'utf8').toString('base64url')}.${sig}`;
}

export function verifyRenderToken(token, expectedFormKey, masterSecret) {
  const parts = String(token || '').split('.');
  if (parts.length !== 2) return { valid: false, reason: 'malformed_render_token' };
  let decoded;
  try {
    decoded = Buffer.from(parts[0], 'base64url').toString('utf8');
  } catch {
    return { valid: false, reason: 'corrupted_render_token' };
  }
  const expectedSig = crypto
    .createHmac('sha256', deriveKey32(masterSecret, 'formvault-render-ts-v1'))
    .update(decoded)
    .digest('base64url')
    .slice(0, 22);
  if (!timingSafeEqualStr(parts[1], expectedSig)) {
    return { valid: false, reason: 'invalid_render_token_signature' };
  }
  const idx = decoded.lastIndexOf(':');
  if (idx === -1) return { valid: false, reason: 'invalid_render_token_payload' };
  const fKey = decoded.slice(0, idx);
  const ts = Number(decoded.slice(idx + 1));
  if (fKey !== expectedFormKey || !Number.isFinite(ts)) {
    return { valid: false, reason: 'render_token_form_mismatch' };
  }
  return { valid: true, issuedAtMs: ts };
}

// ---------------------------------------------------------------------------
// SSRF Protection Guard (Cloud Metadata, Loopback, RFC1918, IPv6, Creds)
// ---------------------------------------------------------------------------
function isPrivateIpv4(ip) {
  const parts = ip.split('.').map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // Cloud metadata / link-local
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a >= 224) return true; // Multicast / reserved
  return false;
}

function isPrivateIpv6(ip) {
  const lower = ip.toLowerCase().replace(/^\[|\]$/g, '');
  if (lower === '::1' || lower === '::' || lower === '0:0:0:0:0:0:0:1') return true;
  if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // Unique local (includes fd00:ec2::254)
  if (lower.startsWith('fe8') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) return true; // Link-local
  const mappedV4 = lower.match(/::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mappedV4) return isPrivateIpv4(mappedV4[1]);
  return false;
}

export function assertSafeWebhookUrl(rawUrl, { allowPrivate = false } = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || ''));
  } catch {
    const err = new Error('Invalid URL format');
    err.statusCode = 400;
    err.code = 'INVALID_URL';
    throw err;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    const err = new Error(`Disallowed URL scheme: ${parsed.protocol}`);
    err.statusCode = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }
  if (parsed.username || parsed.password) {
    const err = new Error('URLs with embedded credentials are not allowed');
    err.statusCode = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }
  if (allowPrivate) return parsed.toString();

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const blockedHosts = new Set([
    'localhost',
    'localhost.localdomain',
    'metadata.google.internal',
    'metadata.goog',
    '169.254.169.254',
    'instance-data'
  ]);
  if (blockedHosts.has(host) || host.endsWith('.local') || host.endsWith('.internal') || host.endsWith('.localhost')) {
    const err = new Error(`Blocked internal/metadata host: ${host}`);
    err.statusCode = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }
  const ipVer = net.isIP(host);
  if (ipVer === 4 && isPrivateIpv4(host)) {
    const err = new Error(`Blocked private/reserved IPv4 host: ${host}`);
    err.statusCode = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }
  if (ipVer === 6 && isPrivateIpv6(host)) {
    const err = new Error(`Blocked private/reserved IPv6 host: ${host}`);
    err.statusCode = 400;
    err.code = 'SSRF_BLOCKED';
    throw err;
  }
  return parsed.toString();
}

export function isOriginAllowed(origin, allowedOrigins = []) {
  if (!Array.isArray(allowedOrigins) || allowedOrigins.length === 0) return true;
  if (allowedOrigins.includes('*')) return true;
  if (!origin) return true;
  let normOrigin;
  try {
    const u = new URL(origin);
    normOrigin = `${u.protocol}//${u.host}`.toLowerCase();
  } catch {
    return false;
  }
  for (const rule of allowedOrigins) {
    const r = String(rule || '').trim().toLowerCase();
    if (!r) continue;
    if (r === normOrigin) return true;
    if (r.startsWith('https://*.') || r.startsWith('http://*.')) {
      const proto = r.startsWith('https://') ? 'https://' : 'http://';
      const suffix = r.slice(proto.length + 1); // ".example.com"
      if (normOrigin.startsWith(proto) && normOrigin.endsWith(suffix)) return true;
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// Dual-Secret HMAC-SHA256 Webhook Signatures
// ---------------------------------------------------------------------------
export function signWebhookPayload(rawBody, secret, timestampSec = Math.floor(Date.now() / 1000)) {
  const mac = crypto
    .createHmac('sha256', String(secret))
    .update(`${timestampSec}.${rawBody}`, 'utf8')
    .digest('hex');
  return {
    timestamp: String(timestampSec),
    signature: `t=${timestampSec},v1=${mac}`
  };
}

export function verifyWebhookSignatureHeader(rawBody, signatureHeader, secrets, toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000)) {
  const secretList = Array.isArray(secrets) ? secrets.filter(Boolean) : [secrets].filter(Boolean);
  if (secretList.length === 0) return { valid: false, reason: 'no_secrets' };
  const raw = String(signatureHeader || '');
  const parts = raw.split(',').map((p) => p.trim());
  const tPart = parts.find((p) => p.startsWith('t='));
  const v1Parts = parts.filter((p) => p.startsWith('v1=')).map((p) => p.slice(3));
  if (!tPart || v1Parts.length === 0) return { valid: false, reason: 'malformed_header' };
  const ts = Number(tPart.slice(2));
  if (!Number.isFinite(ts)) return { valid: false, reason: 'invalid_timestamp' };
  if (Math.abs(nowSec - ts) > toleranceSec) return { valid: false, reason: 'timestamp_out_of_window' };
  for (const secret of secretList) {
    const expected = crypto
      .createHmac('sha256', String(secret))
      .update(`${ts}.${rawBody}`, 'utf8')
      .digest('hex');
    for (const candidate of v1Parts) {
      if (timingSafeEqualStr(expected, candidate)) {
        return { valid: true, timestamp: ts };
      }
    }
  }
  return { valid: false, reason: 'signature_mismatch' };
}

// ---------------------------------------------------------------------------
// Tamper-Evident SHA-256 Hash-Chained Audit Ledger
// ---------------------------------------------------------------------------
export function appendAuditEntry(state, { action, actor = 'system', formId = null, targetId = null, ip = null, details = {} }) {
  if (!Array.isArray(state.auditLog)) state.auditLog = [];
  const prev = state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1] : null;
  const seq = prev ? prev.seq + 1 : 1;
  const prevHash = prev ? prev.hash : 'GENESIS';
  const timestamp = new Date().toISOString();
  const base = {
    seq,
    id: randomId('aud', 6),
    timestamp,
    action: String(action),
    actor: String(actor),
    formId: formId || null,
    targetId: targetId || null,
    ipHash: ip ? sha256Hex(ip).slice(0, 16) : null,
    details: details || {},
    prevHash
  };
  const hash = sha256Hex(JSON.stringify(base));
  const entry = { ...base, hash };
  state.auditLog.push(entry);
  return entry;
}

export function verifyAuditChain(auditLog = []) {
  let expectedPrev = 'GENESIS';
  for (let i = 0; i < auditLog.length; i += 1) {
    const entry = auditLog[i];
    if (entry.seq !== i + 1) {
      return { valid: false, checked: i + 1, brokenAtSeq: entry.seq, reason: 'sequence_gap' };
    }
    if (entry.prevHash !== expectedPrev) {
      return { valid: false, checked: i + 1, brokenAtSeq: entry.seq, reason: 'prev_hash_mismatch' };
    }
    const { hash, ...base } = entry;
    const recomputed = sha256Hex(JSON.stringify(base));
    if (!timingSafeEqualStr(hash, recomputed)) {
      return { valid: false, checked: i + 1, brokenAtSeq: entry.seq, reason: 'entry_hash_tampered' };
    }
    expectedPrev = hash;
  }
  return { valid: true, checked: auditLog.length, headHash: expectedPrev };
}

export function maskPiiPreview(fieldType, value) {
  const str = String(value ?? '');
  if (!str) return '';
  if (fieldType === 'email' && str.includes('@')) {
    const [local, domain] = str.split('@');
    const visible = local.slice(0, Math.min(2, local.length));
    return `${visible}***@${domain}`;
  }
  if (str.length <= 4) return '****';
  return `${str.slice(0, 2)}${'*'.repeat(Math.min(6, str.length - 4))}${str.slice(-2)}`;
}
