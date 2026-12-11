import crypto from 'node:crypto';
import net from 'node:net';

export const TOKEN_ROLES = Object.freeze({
  ADMIN: 'admin',
  PUBLIC_SITE: 'public_site',
  DPO: 'dpo',
  OBSERVER: 'observer'
});

const ROLE_PREFIX = Object.freeze({
  [TOKEN_ROLES.ADMIN]: 'cv_adm_',
  [TOKEN_ROLES.PUBLIC_SITE]: 'cv_pub_',
  [TOKEN_ROLES.DPO]: 'cv_dpo_',
  [TOKEN_ROLES.OBSERVER]: 'cv_obs_'
});

export function generateId(prefix = 'cv') {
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
  return `${str.slice(0, 6)}••••${str.slice(-4)}`;
}

// =========================================================================
// AES-256-GCM Secret Envelope with AAD Integrity Binding
// =========================================================================
function deriveAesKey(masterSecret) {
  return crypto.createHash('sha256').update(`consentvault:kek:${String(masterSecret)}`).digest();
}

export function encryptSecret(plaintext, masterSecret, aad = 'consentvault') {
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

export function decryptSecret(envelope, masterSecret, aad = 'consentvault') {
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
// Native Node.js Ed25519 Asymmetric Keypair & Dual-Key Rotation
// =========================================================================
export function generateEd25519Keypair(keyId = generateId('edk')) {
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

export function signPayloadEd25519(canonicalPayload, keyRecord, masterSecret) {
  const privateKeyPem = decryptSecret(keyRecord.privateKeyEnc, masterSecret, `ed25519:${keyRecord.keyId}`);
  const sig = crypto.sign(null, Buffer.from(canonicalPayload, 'utf8'), privateKeyPem);
  return sig.toString('base64url');
}

export function verifyPayloadEd25519(canonicalPayload, signatureB64Url, publicKeyPem) {
  try {
    const sigBuf = Buffer.from(String(signatureB64Url || ''), 'base64url');
    return crypto.verify(null, Buffer.from(canonicalPayload, 'utf8'), publicKeyPem, sigBuf);
  } catch {
    return false;
  }
}

// =========================================================================
// Scoped RBAC API Token Generator
// =========================================================================
export function generateApiToken(role, name, { siteAllowlist = [], rawOverride = null } = {}) {
  const prefix = ROLE_PREFIX[role] || 'cv_tok_';
  const raw = rawOverride || `${prefix}${crypto.randomBytes(20).toString('hex')}`;
  return {
    rawToken: raw,
    record: {
      id: generateId('tok'),
      name: String(name || role),
      role,
      tokenPrefix: `${raw.slice(0, 12)}...`,
      tokenHash: sha256Hex(raw),
      siteAllowlist: Array.isArray(siteAllowlist) ? siteAllowlist.filter(Boolean) : [],
      createdAt: new Date().toISOString(),
      revokedAt: null
    }
  };
}

// =========================================================================
// SSRF Cloud Metadata / RFC1918 / Loopback Guard
// =========================================================================
function isPrivateIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // Cloud metadata 169.254.169.254
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a >= 224) return true;
  return false;
}

function isPrivateIpv6(ip) {
  const normalized = ip.toLowerCase();
  if (normalized === '::1' || normalized === '::') return true;
  if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true;
  if (normalized.startsWith('fe8') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) return true;
  if (normalized.startsWith('::ffff:')) {
    const v4 = normalized.slice(7);
    if (net.isIPv4(v4)) return isPrivateIpv4(v4);
  }
  return false;
}

export function validateOutboundUrl(rawUrl, { allowPrivate = false } = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || ''));
  } catch {
    return { ok: false, reason: 'Invalid URL syntax' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, reason: `Disallowed URL protocol: ${parsed.protocol}` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: 'Embedded credentials in URL are forbidden' };
  }
  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!hostname) return { ok: false, reason: 'Empty hostname' };

  if (!allowPrivate) {
    const blockedHosts = new Set([
      'localhost',
      '127.0.0.1',
      '0.0.0.0',
      '::1',
      'metadata.google.internal',
      'metadata.goog',
      '169.254.169.254',
      'instance-data'
    ]);
    if (
      blockedHosts.has(hostname) ||
      hostname.endsWith('.local') ||
      hostname.endsWith('.internal') ||
      hostname.endsWith('.localhost')
    ) {
      return { ok: false, reason: `SSRF blocked host: ${hostname}` };
    }
    const ipType = net.isIP(hostname);
    if (ipType === 4 && isPrivateIpv4(hostname)) {
      return { ok: false, reason: `SSRF blocked private IPv4: ${hostname}` };
    }
    if (ipType === 6 && isPrivateIpv6(hostname)) {
      return { ok: false, reason: `SSRF blocked private IPv6: ${hostname}` };
    }
    // Numeric/decimal IP bypass attempt (e.g. http://2130706433)
    if (/^\d+$/.test(hostname) || /^0x[0-9a-f]+$/i.test(hostname)) {
      return { ok: false, reason: `SSRF blocked encoded IP host: ${hostname}` };
    }
  }
  return { ok: true, url: parsed.toString(), hostname };
}

// =========================================================================
// Dual-Secret HMAC-SHA256 Webhook Signing & Replay Tolerance
// =========================================================================
export function signWebhookPayload(rawBody, secrets, timestampSec = Math.floor(Date.now() / 1000)) {
  const list = (Array.isArray(secrets) ? secrets : [secrets]).filter(Boolean);
  const ts = String(timestampSec);
  const sigs = list.map((sec) => {
    const digest = crypto.createHmac('sha256', String(sec)).update(`${ts}.${rawBody}`).digest('hex');
    return `v1=${digest}`;
  });
  return {
    timestamp: ts,
    signatureHeader: sigs.join(',')
  };
}

export function verifyWebhookSignature(rawBody, signatureHeader, timestampHeader, secrets, toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000)) {
  if (!signatureHeader || !timestampHeader) {
    return { valid: false, reason: 'Missing signature or timestamp header' };
  }
  const ts = Number(timestampHeader);
  if (!Number.isFinite(ts)) {
    return { valid: false, reason: 'Invalid timestamp header' };
  }
  if (Math.abs(nowSec - ts) > toleranceSec) {
    return { valid: false, reason: `Timestamp outside replay tolerance (${toleranceSec}s)` };
  }
  const presented = String(signatureHeader)
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.startsWith('v1='))
    .map((s) => s.slice(3));
  if (presented.length === 0) {
    return { valid: false, reason: 'No v1 signatures found' };
  }
  const secretList = (Array.isArray(secrets) ? secrets : [secrets]).filter(Boolean);
  for (let i = 0; i < secretList.length; i++) {
    const expected = crypto.createHmac('sha256', String(secretList[i])).update(`${timestampHeader}.${rawBody}`).digest('hex');
    for (const candidate of presented) {
      if (timingSafeEqualStr(expected, candidate)) {
        return { valid: true, matchedSecretIndex: i, timestamp: ts };
      }
    }
  }
  return { valid: false, reason: 'Signature mismatch' };
}

// =========================================================================
// Zero-Leakage HMAC-Signed Data Subject Portal Tokens
// =========================================================================
export function signSubjectPortalToken(payload, signingSecret) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', String(signingSecret)).update(`cv_portal:${body}`).digest('base64url');
  return `${body}.${sig}`;
}

export function verifySubjectPortalToken(token, signingSecret, nowMs = Date.now()) {
  const str = String(token || '');
  const dot = str.indexOf('.');
  if (dot <= 0) return { valid: false, reason: 'Malformed portal token' };
  const body = str.slice(0, dot);
  const sig = str.slice(dot + 1);
  const expected = crypto.createHmac('sha256', String(signingSecret)).update(`cv_portal:${body}`).digest('base64url');
  if (!timingSafeEqualStr(sig, expected)) {
    return { valid: false, reason: 'Invalid portal token signature' };
  }
  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!parsed.subjectId || !parsed.siteId || !parsed.jti || !parsed.exp) {
      return { valid: false, reason: 'Incomplete portal token claims' };
    }
    if (nowMs > Number(parsed.exp)) {
      return { valid: false, reason: 'Portal token expired' };
    }
    return { valid: true, claims: parsed };
  } catch {
    return { valid: false, reason: 'Corrupt portal token payload' };
  }
}

// =========================================================================
// Tamper-Evident SHA-256 Admin Audit Chain
// =========================================================================
export function appendAudit(state, { actor = 'system', action, resourceType, resourceId = null, details = {} }) {
  if (!Array.isArray(state.auditLog)) state.auditLog = [];
  const prev = state.auditLog[state.auditLog.length - 1];
  const prevHash = prev ? prev.hash : 'GENESIS_CONSENTVAULT_AUDIT';
  const entryCore = {
    seq: state.auditLog.length + 1,
    id: generateId('aud'),
    ts: new Date().toISOString(),
    actor: String(actor),
    action: String(action),
    resourceType: String(resourceType),
    resourceId: resourceId ? String(resourceId) : null,
    details,
    prevHash
  };
  const hash = sha256Hex(canonicalJson(entryCore));
  const entry = { ...entryCore, hash };
  state.auditLog.push(entry);
  return entry;
}

export function verifyAuditChain(auditLog = []) {
  let expectedPrev = 'GENESIS_CONSENTVAULT_AUDIT';
  for (let i = 0; i < auditLog.length; i++) {
    const entry = auditLog[i];
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        checked: i + 1,
        brokenAtSeq: entry.seq,
        reason: `Broken prevHash link at seq ${entry.seq}`
      };
    }
    const { hash, ...core } = entry;
    const recomputed = sha256Hex(canonicalJson(core));
    if (!timingSafeEqualStr(hash, recomputed)) {
      return {
        valid: false,
        checked: i + 1,
        brokenAtSeq: entry.seq,
        reason: `Hash mismatch at seq ${entry.seq}`
      };
    }
    expectedPrev = hash;
  }
  return {
    valid: true,
    checked: auditLog.length,
    headHash: auditLog.length ? auditLog[auditLog.length - 1].hash : 'GENESIS_CONSENTVAULT_AUDIT'
  };
}
