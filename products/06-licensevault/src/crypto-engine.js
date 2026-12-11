import crypto from 'node:crypto';
import { canonicalStringify } from './audit-chain.js';
import { sanitizePrefix } from './security.js';

// Unambiguous Crockford-style Base32 alphabet (no 0/O/1/I/L to prevent user typos)
const KEY_ALPHABET = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';

/**
 * CRC-16/CCITT-FALSE checksum for instant client-side license key typo detection.
 */
export function crc16Ccitt(input) {
  const buf = Buffer.from(String(input), 'utf8');
  let crc = 0xffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i] << 8;
    for (let j = 0; j < 8; j++) {
      if ((crc & 0x8000) !== 0) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return crc;
}

function encodeCrc16To4Chars(crc) {
  // 16 bits -> 4 characters from 31-char alphabet (base-31 holds up to 923,521 > 65,535)
  let n = crc & 0xffff;
  const chars = [];
  for (let i = 0; i < 4; i++) {
    chars.unshift(KEY_ALPHABET[n % KEY_ALPHABET.length]);
    n = Math.floor(n / KEY_ALPHABET.length);
  }
  return chars.join('');
}

function randomSegment(length = 4) {
  const bytes = crypto.randomBytes(length * 2);
  let out = '';
  for (let i = 0; i < length; i++) {
    out += KEY_ALPHABET[bytes[i] % KEY_ALPHABET.length];
  }
  return out;
}

/**
 * Generates a human-friendly license key: PREFIX-XXXX-XXXX-XXXX-CCCC
 * where CCCC is a deterministic CRC-16/CCITT check segment over PREFIX-XXXX-XXXX-XXXX.
 */
export function generateLicenseKey(prefix = 'LVLT') {
  const cleanPrefix = sanitizePrefix(prefix, 'LVLT');
  const body = `${cleanPrefix}-${randomSegment(4)}-${randomSegment(4)}-${randomSegment(4)}`;
  const check = encodeCrc16To4Chars(crc16Ccitt(body));
  return `${body}-${check}`;
}

/**
 * Validates syntax and built-in CRC-16 check segment before hitting storage/network.
 */
export function validateLicenseKeyFormat(rawKey) {
  if (typeof rawKey !== 'string') {
    return { valid: false, normalized: '', reason: 'License key must be a string' };
  }
  const normalized = rawKey.trim().toUpperCase();
  const parts = normalized.split('-');
  if (parts.length !== 5) {
    return { valid: false, normalized, reason: 'Expected 5 dash-separated segments (PREFIX-XXXX-XXXX-XXXX-CCCC)' };
  }
  const [prefix, s1, s2, s3, check] = parts;
  if (!/^[A-Z0-9]{2,8}$/.test(prefix)) {
    return { valid: false, normalized, reason: 'Invalid product prefix segment' };
  }
  const bodySegments = [s1, s2, s3];
  for (const seg of bodySegments) {
    if (seg.length !== 4 || [...seg].some((ch) => !KEY_ALPHABET.includes(ch))) {
      return { valid: false, normalized, reason: `Invalid character in segment "${seg}"` };
    }
  }
  if (check.length !== 4 || [...check].some((ch) => !KEY_ALPHABET.includes(ch))) {
    return { valid: false, normalized, reason: 'Invalid checksum segment format' };
  }
  const body = `${prefix}-${s1}-${s2}-${s3}`;
  const expectedCheck = encodeCrc16To4Chars(crc16Ccitt(body));
  if (check !== expectedCheck) {
    return { valid: false, normalized, reason: 'License key checksum mismatch (possible typo)' };
  }
  return { valid: true, normalized, prefix, reason: null };
}

export function hashLicenseKey(normalizedKey) {
  return crypto.createHash('sha256').update(String(normalizedKey).trim().toUpperCase(), 'utf8').digest('hex');
}

export function maskLicenseKey(rawKey) {
  const parts = String(rawKey || '').trim().toUpperCase().split('-');
  if (parts.length === 5) {
    return `${parts[0]}-****-****-${parts[3]}-${parts[4]}`;
  }
  const s = String(rawKey || '');
  if (s.length <= 8) return '****';
  return `${s.slice(0, 4)}****${s.slice(-4)}`;
}

/**
 * Generates a native Ed25519 asymmetric keypair (PEM PKCS8 private + SPKI public) with a Key ID.
 */
export function generateEd25519KeyPair(label = '') {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
  const fingerprint = computePublicKeyFingerprint(publicKey);
  const kid = `ed25519_${fingerprint.slice(0, 12)}`;
  return {
    kid,
    label,
    algorithm: 'Ed25519',
    publicKeyPem: publicKey,
    privateKeyPem: privateKey,
    fingerprint,
    createdAt: new Date().toISOString()
  };
}

export function computePublicKeyFingerprint(publicKeyPem) {
  return crypto.createHash('sha256').update(String(publicKeyPem).trim(), 'utf8').digest('hex');
}

export function normalizeMachineFingerprint(rawFingerprint) {
  if (typeof rawFingerprint !== 'string' || !rawFingerprint.trim()) {
    throw Object.assign(new Error('Machine fingerprint is required'), { statusCode: 400, code: 'INVALID_FINGERPRINT' });
  }
  const trimmed = rawFingerprint.trim();
  if (/^fp_[a-f0-9]{32,64}$/i.test(trimmed)) {
    return trimmed.toLowerCase();
  }
  const digest = crypto.createHash('sha256').update(trimmed, 'utf8').digest('hex');
  return `fp_${digest.slice(0, 40)}`;
}

/**
 * Signs an activation certificate payload using Ed25519.
 * Returns both a compact token ("LV1.<b64url_payload>.<b64url_sig>") and structured JSON envelope.
 */
export function signOfflineCertificate(payload, { privateKeyPem, kid }) {
  if (!privateKeyPem) {
    throw Object.assign(new Error('Product signing key is missing'), { statusCode: 500, code: 'SIGNING_KEY_MISSING' });
  }
  const canonicalPayload = canonicalStringify({
    v: 1,
    alg: 'Ed25519',
    kid,
    ...payload
  });
  const payloadBytes = Buffer.from(canonicalPayload, 'utf8');
  const signatureBytes = crypto.sign(null, payloadBytes, privateKeyPem);
  const payloadB64 = payloadBytes.toString('base64url');
  const signatureB64 = signatureBytes.toString('base64url');
  const token = `LV1.${payloadB64}.${signatureB64}`;
  const certificateHash = crypto.createHash('sha256').update(token, 'utf8').digest('hex');

  return {
    version: 1,
    algorithm: 'Ed25519',
    kid,
    token,
    certificateHash,
    payload: JSON.parse(canonicalPayload),
    signature: signatureB64
  };
}

/**
 * Verifies an offline activation certificate token or JSON envelope purely with Ed25519 public key(s).
 * Zero network calls required — supports air-gapped verification & dual-key rotation grace.
 */
export function verifyOfflineCertificate(certInput, publicKeysPem, options = {}) {
  const {
    nowMs = Date.now(),
    machineFingerprint = null,
    lastKnownTimeMs = null,
    clockSkewToleranceSec = 300,
    requiredFeature = null
  } = options;

  const keys = Array.isArray(publicKeysPem) ? publicKeysPem.filter(Boolean) : [publicKeysPem].filter(Boolean);
  if (keys.length === 0) {
    return { valid: false, code: 'NO_PUBLIC_KEY', reason: 'At least one Ed25519 public key PEM is required', payload: null };
  }

  let token = '';
  if (typeof certInput === 'string') {
    token = certInput.trim();
  } else if (certInput && typeof certInput === 'object' && typeof certInput.token === 'string') {
    token = certInput.token.trim();
  } else {
    return { valid: false, code: 'MALFORMED_CERT', reason: 'Certificate must be an LV1 token string or certificate object', payload: null };
  }

  const segments = token.split('.');
  if (segments.length !== 3 || segments[0] !== 'LV1') {
    return { valid: false, code: 'MALFORMED_CERT', reason: 'Invalid certificate format (expected LV1.<payload>.<signature>)', payload: null };
  }

  const [, payloadB64, sigB64] = segments;
  let payloadBytes;
  let signatureBytes;
  let payload;
  try {
    payloadBytes = Buffer.from(payloadB64, 'base64url');
    signatureBytes = Buffer.from(sigB64, 'base64url');
    payload = JSON.parse(payloadBytes.toString('utf8'));
  } catch {
    return { valid: false, code: 'MALFORMED_CERT', reason: 'Failed to decode certificate payload or signature', payload: null };
  }

  // Verify Ed25519 signature against provided public key(s)
  let verifiedByKeyIndex = -1;
  for (let i = 0; i < keys.length; i++) {
    try {
      const ok = crypto.verify(null, payloadBytes, keys[i], signatureBytes);
      if (ok) {
        verifiedByKeyIndex = i;
        break;
      }
    } catch {
      // Try next key in rotation ring
    }
  }

  if (verifiedByKeyIndex === -1) {
    return { valid: false, code: 'INVALID_SIGNATURE', reason: 'Ed25519 signature verification failed (tampered or wrong public key)', payload };
  }

  // Clock rollback check
  const skewMs = Math.max(0, Number(clockSkewToleranceSec || 0)) * 1000;
  if (lastKnownTimeMs !== null && Number.isFinite(Number(lastKnownTimeMs))) {
    if (nowMs + skewMs < Number(lastKnownTimeMs)) {
      return {
        valid: false,
        code: 'CLOCK_ROLLBACK_DETECTED',
        reason: 'System clock appears rolled back prior to last verified timestamp',
        payload
      };
    }
  }

  const issuedAtMs = Date.parse(payload.issuedAt || '');
  if (Number.isFinite(issuedAtMs) && nowMs + skewMs < issuedAtMs) {
    return {
      valid: false,
      code: 'CLOCK_ROLLBACK_DETECTED',
      reason: 'System clock is behind certificate issuedAt timestamp',
      payload
    };
  }

  // Status check
  if (payload.status && payload.status !== 'active' && payload.status !== 'grace') {
    return {
      valid: false,
      code: `LICENSE_${String(payload.status).toUpperCase()}`,
      reason: `License certificate status is "${payload.status}"`,
      payload
    };
  }

  // Offline certificate lease expiry
  if (payload.certExpiresAt) {
    const certExpMs = Date.parse(payload.certExpiresAt);
    if (Number.isFinite(certExpMs) && nowMs - skewMs > certExpMs) {
      return {
        valid: false,
        code: 'OFFLINE_LEASE_EXPIRED',
        reason: `Offline activation certificate expired at ${payload.certExpiresAt}`,
        payload
      };
    }
  }

  // License hard expiry (accounting for grace period if present)
  const hardExpiryIso = payload.graceUntil || payload.licenseExpiresAt;
  if (hardExpiryIso) {
    const expMs = Date.parse(hardExpiryIso);
    if (Number.isFinite(expMs) && nowMs - skewMs > expMs) {
      return {
        valid: false,
        code: 'LICENSE_EXPIRED',
        reason: `License expired at ${hardExpiryIso}`,
        payload
      };
    }
  }

  // Machine binding check
  if (payload.machineFingerprint && machineFingerprint) {
    const normalizedExpected = normalizeMachineFingerprint(machineFingerprint);
    if (payload.machineFingerprint !== normalizedExpected && payload.machineFingerprint !== machineFingerprint) {
      return {
        valid: false,
        code: 'MACHINE_MISMATCH',
        reason: 'Certificate is bound to a different machine fingerprint',
        payload
      };
    }
  }

  // Optional required feature entitlement check
  if (requiredFeature) {
    const ent = payload.entitlements || {};
    if (!ent[requiredFeature]) {
      return {
        valid: false,
        code: 'ENTITLEMENT_MISSING',
        reason: `License does not grant required feature "${requiredFeature}"`,
        payload
      };
    }
  }

  const inGracePeriod =
    Boolean(payload.licenseExpiresAt) &&
    Number.isFinite(Date.parse(payload.licenseExpiresAt)) &&
    nowMs > Date.parse(payload.licenseExpiresAt);

  return {
    valid: true,
    code: inGracePeriod ? 'VALID_IN_GRACE' : 'VALID',
    inGracePeriod,
    verifiedWithBackupKey: verifiedByKeyIndex > 0,
    reason: null,
    payload
  };
}
