import crypto from 'node:crypto';

const AES_ALGO = 'aes-256-gcm';
const IV_BYTES = 12;
const KEY_BYTES = 32;
const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1 };

export function randomId(prefix = '') {
  const raw = crypto.randomBytes(9).toString('base64url');
  return prefix ? `${prefix}_${raw}` : raw;
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input)).digest('hex');
}

export function hmacSha256Hex(secret, payload) {
  return crypto.createHmac('sha256', secret).update(payload).digest('hex');
}

export function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    // Compare against dummy buffer of equal length to avoid timing leak
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Derives a 32-byte Key Encryption Key (KEK) from a raw passphrase, hex, or base64 secret.
 */
export function deriveMasterKey(secretMaterial, saltHex = 'envguard-kek-v1-salt') {
  if (Buffer.isBuffer(secretMaterial) && secretMaterial.length === KEY_BYTES) {
    return Buffer.from(secretMaterial);
  }
  if (typeof secretMaterial === 'string') {
    const trimmed = secretMaterial.trim();
    if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
      return Buffer.from(trimmed, 'hex');
    }
    return crypto.scryptSync(trimmed, saltHex, KEY_BYTES, SCRYPT_PARAMS);
  }
  throw new Error('Invalid master key material');
}

export function generateRawKeyHex() {
  return crypto.randomBytes(KEY_BYTES).toString('hex');
}

export function keyFingerprint(keyBuffer) {
  return crypto.createHash('sha256').update(keyBuffer).digest('hex').slice(0, 16);
}

/**
 * Encrypts plaintext UTF-8 string using AES-256-GCM with optional AAD binding.
 */
export function aesGcmEncrypt(keyBuffer, plaintext, aad = '') {
  if (!Buffer.isBuffer(keyBuffer) || keyBuffer.length !== KEY_BYTES) {
    throw new Error('AES-256-GCM requires a 32-byte key');
  }
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(AES_ALGO, keyBuffer, iv);
  if (aad) {
    cipher.setAAD(Buffer.from(aad, 'utf8'));
  }
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(String(plaintext), 'utf8')),
    cipher.final()
  ]);
  const authTag = cipher.getAuthTag();
  return {
    alg: AES_ALGO,
    iv: iv.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
    authTag: authTag.toString('base64')
  };
}

/**
 * Decrypts an AES-256-GCM envelope with mandatory AAD verification.
 */
export function aesGcmDecrypt(keyBuffer, envelope, aad = '') {
  if (!Buffer.isBuffer(keyBuffer) || keyBuffer.length !== KEY_BYTES) {
    throw new Error('AES-256-GCM requires a 32-byte key');
  }
  if (!envelope || !envelope.iv || !envelope.ciphertext || !envelope.authTag) {
    throw new Error('Malformed encrypted envelope');
  }
  const iv = Buffer.from(envelope.iv, 'base64');
  const ciphertext = Buffer.from(envelope.ciphertext, 'base64');
  const authTag = Buffer.from(envelope.authTag, 'base64');

  const decipher = crypto.createDecipheriv(AES_ALGO, keyBuffer, iv);
  if (aad) {
    decipher.setAAD(Buffer.from(aad, 'utf8'));
  }
  decipher.setAuthTag(authTag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return plaintext.toString('utf8');
}

/**
 * Envelope Encryption Helpers for Per-Project DEKs
 */
export function buildDekAad(projectId, dekVersion) {
  return `envguard:dek:project=${projectId}:v=${dekVersion}`;
}

export function buildSecretAad(projectId, envName, secretKey, secretVersion) {
  return `envguard:secret:project=${projectId}:env=${envName}:key=${secretKey}:v=${secretVersion}`;
}

export function generateWrappedProjectDek(kekBuffer, kekVersion, projectId, dekVersion = 1) {
  const rawDek = crypto.randomBytes(KEY_BYTES);
  const aad = buildDekAad(projectId, dekVersion);
  const wrapped = aesGcmEncrypt(kekBuffer, rawDek.toString('base64'), aad);
  return {
    dekVersion,
    kekVersion,
    fingerprint: keyFingerprint(rawDek),
    wrapped
  };
}

export function unwrapProjectDek(kekBuffer, projectId, dekRecord) {
  const aad = buildDekAad(projectId, dekRecord.dekVersion);
  const dekB64 = aesGcmDecrypt(kekBuffer, dekRecord.wrapped, aad);
  const dekBuf = Buffer.from(dekB64, 'base64');
  if (dekBuf.length !== KEY_BYTES) {
    throw new Error('Unwrapped DEK length mismatch');
  }
  return dekBuf;
}

export function rewrapProjectDek(oldKekBuffer, newKekBuffer, newKekVersion, projectId, dekRecord) {
  const rawDek = unwrapProjectDek(oldKekBuffer, projectId, dekRecord);
  const aad = buildDekAad(projectId, dekRecord.dekVersion);
  const wrapped = aesGcmEncrypt(newKekBuffer, rawDek.toString('base64'), aad);
  return {
    dekVersion: dekRecord.dekVersion,
    kekVersion: newKekVersion,
    fingerprint: dekRecord.fingerprint || keyFingerprint(rawDek),
    wrapped
  };
}

/**
 * Passphrase-derived encryption for Ephemeral Shares (adds a second independent scrypt layer)
 */
export function encryptWithPassphrase(plaintext, passphrase, aad = '') {
  const salt = crypto.randomBytes(16).toString('hex');
  const key = crypto.scryptSync(String(passphrase), salt, KEY_BYTES, SCRYPT_PARAMS);
  const envelope = aesGcmEncrypt(key, plaintext, aad);
  return { salt, envelope };
}

export function decryptWithPassphrase(encryptedObj, passphrase, aad = '') {
  const key = crypto.scryptSync(String(passphrase), encryptedObj.salt, KEY_BYTES, SCRYPT_PARAMS);
  return aesGcmDecrypt(key, encryptedObj.envelope, aad);
}

/**
 * Safe fingerprint for cross-environment diffing without revealing raw secret values.
 */
export function secretValueFingerprint(dekBuffer, value) {
  return crypto.createHmac('sha256', dekBuffer).update(String(value)).digest('hex').slice(0, 16);
}

/**
 * Mints a scoped service token (evg_live_<prefix>_<secret>). Only prefix + SHA-256 hash stored.
 */
export function mintServiceToken() {
  const prefix = crypto.randomBytes(4).toString('hex');
  const secret = crypto.randomBytes(20).toString('base64url');
  const token = `evg_live_${prefix}_${secret}`;
  return {
    token,
    prefix: `evg_live_${prefix}`,
    tokenHash: sha256Hex(token)
  };
}

/**
 * Webhook signing (Standard Webhooks compatible headers)
 */
export function signWebhookPayload(secret, timestampSec, rawBody) {
  const signedContent = `${timestampSec}.${rawBody}`;
  const sig = hmacSha256Hex(secret, signedContent);
  return `v1=${sig}`;
}

export function verifyWebhookSignature(secret, timestampSec, rawBody, signatureHeader, toleranceSec = 300) {
  if (!secret || !signatureHeader || !timestampSec) return false;
  const ts = Number(timestampSec);
  if (!Number.isFinite(ts)) return false;
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > toleranceSec) return false;
  const expected = signWebhookPayload(secret, ts, rawBody);
  return timingSafeEqualStr(expected, String(signatureHeader));
}
