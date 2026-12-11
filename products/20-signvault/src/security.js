import crypto from 'node:crypto';
import net from 'node:net';

export const TOKEN_ROLES = Object.freeze({
  ADMIN: 'admin',
  SENDER: 'sender',
  LEGAL: 'legal',
  OBSERVER: 'observer'
});

const ROLE_PREFIX = Object.freeze({
  [TOKEN_ROLES.ADMIN]: 'sv_adm_',
  [TOKEN_ROLES.SENDER]: 'sv_snd_',
  [TOKEN_ROLES.LEGAL]: 'sv_lgl_',
  [TOKEN_ROLES.OBSERVER]: 'sv_obs_'
});

export function generateId(prefix = 'sv') {
  return `${prefix}_${crypto.randomBytes(8).toString('hex')}`;
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input)).digest('hex');
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function maskSecret(secret) {
  const str = String(secret || '');
  if (!str) return '';
  if (str.length <= 8) return '••••••••';
  return `${str.slice(0, 7)}••••${str.slice(-4)}`;
}

// =========================================================================
// AES-256-GCM Secret Envelope with AAD Integrity Binding
// =========================================================================
function deriveAesKey(masterSecret) {
  return crypto.createHash('sha256').update(`signvault:kek:${String(masterSecret)}`).digest();
}

export function encryptSecret(plaintext, masterSecret, aad = 'signvault') {
  const key = deriveAesKey(masterSecret);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(String(aad), 'utf8'));
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    v: 1,
    alg: 'aes-256-gcm',
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ct: encrypted.toString('base64')
  };
}

export function decryptSecret(envelope, masterSecret, aad = 'signvault') {
  if (!envelope || typeof envelope !== 'object' || !envelope.iv || !envelope.tag || !envelope.ct) {
    throw new Error('Invalid encrypted secret envelope');
  }
  const key = deriveAesKey(masterSecret);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(envelope.iv, 'base64'));
  decipher.setAAD(Buffer.from(String(aad), 'utf8'));
  decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
  const plain = Buffer.concat([decipher.update(Buffer.from(envelope.ct, 'base64')), decipher.final()]);
  return plain.toString('utf8');
}

// =========================================================================
// Salted Scrypt Access Code (PIN / 2FA Gate for Sensitive Contracts)
// =========================================================================
export function hashAccessCode(code) {
  const normalized = String(code || '').trim();
  if (normalized.length < 4 || normalized.length > 64) {
    throw new Error('Access code must be between 4 and 64 characters');
  }
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(normalized, salt, 32).toString('hex');
  return { salt, hash: derived, alg: 'scrypt-v1' };
}

export function verifyAccessCodeHash(code, stored) {
  if (!stored || !stored.salt || !stored.hash) return false;
  const normalized = String(code || '').trim();
  if (!normalized) return false;
  const derived = crypto.scryptSync(normalized, stored.salt, 32).toString('hex');
  return timingSafeEqualStr(derived, stored.hash);
}

// =========================================================================
// Native Ed25519 Signing Keypairs & Zero-Downtime Dual-Key Rotation
// =========================================================================
export function generateEd25519Keypair(keyId = generateId('svk')) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const publicJwk = publicKey.export({ format: 'jwk' });
  const fingerprint = sha256Hex(publicKeyPem).slice(0, 16);
  return {
    keyId,
    alg: 'Ed25519',
    fingerprint,
    publicKeyPem,
    privateKeyPem,
    publicJwk: { ...publicJwk, kid: keyId, alg: 'EdDSA', use: 'sig' },
    createdAt: new Date().toISOString(),
    status: 'active'
  };
}

export function createKeyRecord(keypair, masterSecret) {
  return {
    keyId: keypair.keyId,
    alg: 'Ed25519',
    fingerprint: keypair.fingerprint,
    publicKeyPem: keypair.publicKeyPem,
    publicJwk: keypair.publicJwk,
    privateKeyEnc: encryptSecret(keypair.privateKeyPem, masterSecret, `ed25519:${keypair.keyId}`),
    createdAt: keypair.createdAt,
    retiredAt: null,
    status: 'active'
  };
}

export function getActiveSigningKey(state) {
  const keys = state.signingKeys || [];
  const active = keys.find((k) => k.status === 'active');
  if (!active) throw new Error('No active Ed25519 signing key configured');
  return active;
}

export function rotateSigningKey(state, masterSecret) {
  const now = new Date().toISOString();
  for (const k of state.signingKeys || []) {
    if (k.status === 'active') {
      k.status = 'retired';
      k.retiredAt = now;
    }
  }
  const kp = generateEd25519Keypair();
  const record = createKeyRecord(kp, masterSecret);
  state.signingKeys = [record, ...(state.signingKeys || [])];
  return sanitizeKeyRecord(record);
}

export function sanitizeKeyRecord(record) {
  return {
    keyId: record.keyId,
    alg: record.alg,
    fingerprint: record.fingerprint,
    publicKeyPem: record.publicKeyPem,
    publicJwk: record.publicJwk,
    createdAt: record.createdAt,
    retiredAt: record.retiredAt,
    status: record.status
  };
}

export function buildJwks(state) {
  return {
    keys: (state.signingKeys || []).map((k) => ({
      ...k.publicJwk,
      kid: k.keyId,
      alg: 'EdDSA',
      use: 'sig',
      status: k.status,
      fingerprint: k.fingerprint
    }))
  };
}

export function signPayloadEd25519(payloadObj, keyRecord, masterSecret) {
  const privateKeyPem = decryptSecret(keyRecord.privateKeyEnc, masterSecret, `ed25519:${keyRecord.keyId}`);
  const privateKey = crypto.createPrivateKey(privateKeyPem);
  const canonical = canonicalJson(payloadObj);
  const sig = crypto.sign(null, Buffer.from(canonical, 'utf8'), privateKey);
  return {
    keyId: keyRecord.keyId,
    alg: 'Ed25519',
    fingerprint: keyRecord.fingerprint,
    payloadSha256: sha256Hex(canonical),
    signature: sig.toString('base64url'),
    signedAt: new Date().toISOString()
  };
}

export function verifyPayloadEd25519(payloadObj, signatureBase64Url, keyOrJwkOrPem) {
  try {
    let publicKey;
    if (typeof keyOrJwkOrPem === 'string') {
      publicKey = crypto.createPublicKey(keyOrJwkOrPem);
    } else if (keyOrJwkOrPem && keyOrJwkOrPem.publicKeyPem) {
      publicKey = crypto.createPublicKey(keyOrJwkOrPem.publicKeyPem);
    } else if (keyOrJwkOrPem && keyOrJwkOrPem.kty === 'OKP') {
      publicKey = crypto.createPublicKey({ key: keyOrJwkOrPem, format: 'jwk' });
    } else {
      return false;
    }
    const canonical = canonicalJson(payloadObj);
    const sigBuf = Buffer.from(String(signatureBase64Url || ''), 'base64url');
    if (sigBuf.length === 0) return false;
    return crypto.verify(null, Buffer.from(canonical, 'utf8'), publicKey, sigBuf);
  } catch {
    return false;
  }
}

export function verifyWithJwks(payloadObj, signatureBase64Url, keyId, jwksOrRecords) {
  const list = Array.isArray(jwksOrRecords)
    ? jwksOrRecords
    : (jwksOrRecords && Array.isArray(jwksOrRecords.keys) ? jwksOrRecords.keys : []);
  const match = list.find((k) => (k.kid || k.keyId) === keyId);
  if (!match) {
    return { valid: false, reason: 'SIGNING_KEY_NOT_FOUND' };
  }
  const ok = verifyPayloadEd25519(payloadObj, signatureBase64Url, match);
  return ok
    ? { valid: true, keyId, keyStatus: match.status || 'active', fingerprint: match.fingerprint || null }
    : { valid: false, reason: 'ED25519_SIGNATURE_INVALID', keyId };
}

// =========================================================================
// Scoped RBAC API Tokens
// =========================================================================
export function createApiToken({ name, role = TOKEN_ROLES.SENDER, allowedTemplateIds = [], expiresAt = null }) {
  if (!ROLE_PREFIX[role]) {
    throw new Error(`Invalid role: ${role}. Must be one of ${Object.values(TOKEN_ROLES).join(', ')}`);
  }
  const prefix = ROLE_PREFIX[role];
  const rawToken = `${prefix}${crypto.randomBytes(24).toString('base64url')}`;
  const tokenHash = sha256Hex(rawToken);
  const record = {
    id: generateId('tok'),
    name: String(name || `${role}-token`).trim().slice(0, 120),
    role,
    prefix: rawToken.slice(0, 12),
    tokenHash,
    allowedTemplateIds: Array.isArray(allowedTemplateIds) ? allowedTemplateIds.filter(Boolean).map(String) : [],
    status: 'active',
    createdAt: new Date().toISOString(),
    expiresAt: expiresAt || null,
    lastUsedAt: null,
    revokedAt: null
  };
  return { rawToken, record };
}

export function sanitizeTokenRecord(record) {
  return {
    id: record.id,
    name: record.name,
    role: record.role,
    prefix: record.prefix,
    allowedTemplateIds: record.allowedTemplateIds || [],
    status: record.status,
    createdAt: record.createdAt,
    expiresAt: record.expiresAt,
    lastUsedAt: record.lastUsedAt,
    revokedAt: record.revokedAt
  };
}

export function authenticateApiToken(rawToken, state, adminMasterKey) {
  if (!rawToken || typeof rawToken !== 'string') return null;
  const trimmed = rawToken.trim();
  if (!trimmed) return null;

  if (adminMasterKey && timingSafeEqualStr(trimmed, adminMasterKey)) {
    return {
      id: 'master_admin',
      name: 'Master Admin Key',
      role: TOKEN_ROLES.ADMIN,
      allowedTemplateIds: [],
      isMaster: true
    };
  }

  const hash = sha256Hex(trimmed);
  const nowMs = Date.now();
  for (const tok of state.apiTokens || []) {
    if (tok.status !== 'active') continue;
    if (tok.expiresAt && Date.parse(tok.expiresAt) <= nowMs) continue;
    if (timingSafeEqualStr(tok.tokenHash, hash)) {
      tok.lastUsedAt = new Date(nowMs).toISOString();
      return {
        id: tok.id,
        name: tok.name,
        role: tok.role,
        allowedTemplateIds: tok.allowedTemplateIds || [],
        isMaster: false
      };
    }
  }
  return null;
}

export function hasRole(auth, allowedRoles) {
  if (!auth) return false;
  if (auth.role === TOKEN_ROLES.ADMIN) return true;
  return allowedRoles.includes(auth.role);
}

// =========================================================================
// Zero-Leakage HMAC-SHA256 Signer Portal Magic Links + Instant JTI Revocation
// =========================================================================
export function createSignerPortalToken({ envelopeId, signerId, ttlSeconds = 7 * 86400, version = 1 }, masterSecret) {
  const jti = generateId('jti');
  const nowSec = Math.floor(Date.now() / 1000);
  const exp = nowSec + Math.max(60, Math.min(Number(ttlSeconds) || 7 * 86400, 90 * 86400));
  const payload = {
    v: 1,
    typ: 'sv_signer_portal',
    jti,
    envelopeId,
    signerId,
    ver: version,
    iat: nowSec,
    exp
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', `signvault:portal:${String(masterSecret)}`)
    .update(encoded)
    .digest('base64url');
  return {
    token: `${encoded}.${sig}`,
    jti,
    expiresAt: new Date(exp * 1000).toISOString()
  };
}

export function verifySignerPortalToken(token, masterSecret, state, nowMs = Date.now()) {
  if (!token || typeof token !== 'string' || !token.includes('.')) {
    return { valid: false, status: 401, code: 'INVALID_PORTAL_TOKEN', message: 'Malformed signer portal token' };
  }
  const parts = token.trim().split('.');
  if (parts.length !== 2) {
    return { valid: false, status: 401, code: 'INVALID_PORTAL_TOKEN', message: 'Malformed signer portal token' };
  }
  const [encoded, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', `signvault:portal:${String(masterSecret)}`)
    .update(encoded)
    .digest('base64url');

  if (!timingSafeEqualStr(sig, expectedSig)) {
    return { valid: false, status: 401, code: 'INVALID_PORTAL_SIGNATURE', message: 'Portal token signature mismatch' };
  }

  let payload;
  try {
    payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, status: 401, code: 'INVALID_PORTAL_PAYLOAD', message: 'Unable to parse portal token' };
  }

  if (payload.typ !== 'sv_signer_portal' || !payload.envelopeId || !payload.signerId || !payload.jti) {
    return { valid: false, status: 401, code: 'INVALID_PORTAL_CLAIMS', message: 'Invalid portal token claims' };
  }

  const nowSec = Math.floor(nowMs / 1000);
  if (payload.exp && payload.exp < nowSec) {
    return { valid: false, status: 410, code: 'PORTAL_TOKEN_EXPIRED', message: 'Signer portal link has expired' };
  }

  const revoked = state.revokedPortalJtis || {};
  if (revoked[payload.jti]) {
    return {
      valid: false,
      status: 410,
      code: 'PORTAL_TOKEN_REVOKED',
      message: `Signer portal link has been revoked (${revoked[payload.jti].reason || 'revoked'})`
    };
  }

  return { valid: true, payload };
}

export function revokePortalJti(state, jti, reason = 'manual_revoke') {
  if (!jti) return;
  if (!state.revokedPortalJtis) state.revokedPortalJtis = {};
  state.revokedPortalJtis[jti] = {
    revokedAt: new Date().toISOString(),
    reason: String(reason || 'revoked')
  };
}

// =========================================================================
// SSRF Guard (Cloud Metadata, Loopback & Private Networks)
// =========================================================================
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

function isPrivateIpv6(ip) {
  const lower = ip.toLowerCase().replace(/^\[|\]$/g, '');
  if (lower === '::1' || lower === '::' || lower === '0:0:0:0:0:0:0:1') return true;
  if (lower.startsWith('fc') || lower.startsWith('fd')) return true;
  if (lower.startsWith('fe8') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) return true;
  if (lower.startsWith('::ffff:')) {
    const v4 = lower.slice(7);
    if (net.isIPv4(v4)) return isPrivateIpv4(v4);
  }
  return false;
}

export function validateWebhookUrl(rawUrl, { allowPrivate = false } = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    return { ok: false, code: 'INVALID_URL', reason: 'Webhook URL is not a valid URL' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, code: 'UNSUPPORTED_PROTOCOL', reason: 'Only http:// and https:// URLs are allowed' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, code: 'CREDENTIALS_IN_URL', reason: 'Embedded credentials in webhook URL are forbidden' };
  }
  const host = parsed.hostname.toLowerCase();
  if (!allowPrivate) {
    if (
      host === 'localhost' ||
      host.endsWith('.localhost') ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host === 'metadata.google.internal' ||
      host === 'metadata'
    ) {
      return { ok: false, code: 'SSRF_BLOCKED', reason: `Blocked private/metadata hostname: ${host}` };
    }
    const cleanHost = host.replace(/^\[|\]$/g, '');
    const ipType = net.isIP(cleanHost);
    if (ipType === 4 && isPrivateIpv4(cleanHost)) {
      return { ok: false, code: 'SSRF_BLOCKED', reason: `Blocked private/metadata IPv4 address: ${cleanHost}` };
    }
    if (ipType === 6 && isPrivateIpv6(cleanHost)) {
      return { ok: false, code: 'SSRF_BLOCKED', reason: `Blocked private/loopback IPv6 address: ${cleanHost}` };
    }
  }
  return { ok: true, url: parsed.toString() };
}

// =========================================================================
// Dual-Secret HMAC-SHA256 Webhook Signing & Replay-Tolerant Verification
// =========================================================================
export function signWebhookPayload(rawBody, secret, { previousSecret = null, timestampSec = Math.floor(Date.now() / 1000) } = {}) {
  const bodyStr = typeof rawBody === 'string' ? rawBody : JSON.stringify(rawBody);
  const signedContent = `${timestampSec}.${bodyStr}`;
  const v1 = crypto.createHmac('sha256', String(secret)).update(signedContent).digest('hex');
  const parts = [`t=${timestampSec}`, `v1=${v1}`];
  if (previousSecret) {
    const v1Prev = crypto.createHmac('sha256', String(previousSecret)).update(signedContent).digest('hex');
    parts.push(`v1_prev=${v1Prev}`);
  }
  return parts.join(',');
}

export function verifyWebhookSignature(rawBody, signatureHeader, { secret, previousSecret = null, toleranceSeconds = 300, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  if (!signatureHeader || typeof signatureHeader !== 'string') {
    return { valid: false, reason: 'MISSING_SIGNATURE_HEADER' };
  }
  const parsed = {};
  for (const part of signatureHeader.split(',')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    parsed[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  const ts = Number(parsed.t);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > toleranceSeconds) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const bodyStr = typeof rawBody === 'string' ? rawBody : JSON.stringify(rawBody);
  const signedContent = `${ts}.${bodyStr}`;
  const candidateSigs = [parsed.v1, parsed.v1_prev].filter(Boolean);
  const candidateSecrets = [secret, previousSecret].filter(Boolean);

  for (const sec of candidateSecrets) {
    const expected = crypto.createHmac('sha256', String(sec)).update(signedContent).digest('hex');
    for (const sig of candidateSigs) {
      if (timingSafeEqualStr(sig, expected)) {
        return { valid: true, matchedSecret: sec === secret ? 'primary' : 'previous', timestamp: ts };
      }
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

// =========================================================================
// Tamper-Evident SHA-256 Legal Audit Chain
// =========================================================================
export function appendAuditEntry(state, { action, actor = 'system', envelopeId = null, targetId = null, ip = null, userAgent = null, details = {} }) {
  if (!Array.isArray(state.auditLog)) state.auditLog = [];
  const prev = state.auditLog[state.auditLog.length - 1];
  const sequence = prev ? prev.sequence + 1 : 1;
  const prevHash = prev ? prev.entryHash : '0'.repeat(64);
  const timestamp = new Date().toISOString();
  const base = {
    id: generateId('aud'),
    sequence,
    timestamp,
    action: String(action),
    actor: String(actor || 'system'),
    envelopeId: envelopeId || null,
    targetId: targetId || null,
    ip: ip || null,
    userAgent: userAgent ? String(userAgent).slice(0, 240) : null,
    details: details && typeof details === 'object' ? details : {},
    prevHash
  };
  const entryHash = sha256Hex(canonicalJson(base));
  const full = { ...base, entryHash };
  state.auditLog.push(full);
  return full;
}

export function verifyAuditChain(auditLog = []) {
  let expectedPrev = '0'.repeat(64);
  for (let i = 0; i < auditLog.length; i++) {
    const entry = auditLog[i];
    if (entry.sequence !== i + 1) {
      return { valid: false, brokenAt: i, reason: `Sequence mismatch at index ${i} (expected ${i + 1}, got ${entry.sequence})`, checked: i };
    }
    if (entry.prevHash !== expectedPrev) {
      return { valid: false, brokenAt: i, reason: `prevHash link broken at sequence ${entry.sequence}`, checked: i };
    }
    const { entryHash, ...base } = entry;
    const recomputed = sha256Hex(canonicalJson(base));
    if (!timingSafeEqualStr(entryHash, recomputed)) {
      return { valid: false, brokenAt: i, reason: `entryHash tamper detected at sequence ${entry.sequence}`, checked: i };
    }
    expectedPrev = entryHash;
  }
  return {
    valid: true,
    checked: auditLog.length,
    headHash: auditLog.length ? auditLog[auditLog.length - 1].entryHash : '0'.repeat(64)
  };
}
