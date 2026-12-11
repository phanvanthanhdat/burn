'use strict';

const crypto = require('node:crypto');
const { randomId, sha256Hex } = require('./security');

const RETENTION_YEARS = 15;

function ensureVaultKeyring(state) {
  if (!state.vaultKeyring || !Array.isArray(state.vaultKeyring) || state.vaultKeyring.length === 0) {
    state.vaultKeyring = [
      {
        version: 1,
        keyHex: crypto.randomBytes(32).toString('hex'),
        status: 'ACTIVE',
        createdAt: new Date().toISOString(),
      },
    ];
  }
  return state.vaultKeyring;
}

function getActiveVaultKey(state) {
  const ring = ensureVaultKeyring(state);
  const active = ring.find((k) => k.status === 'ACTIVE');
  if (active) return active;
  return ring[0];
}

function encryptVaultItem(state, { siteId, title, category, classification, content, actor }) {
  const activeKey = getActiveVaultKey(state);
  const id = randomId('vault');
  const createdAt = new Date().toISOString();
  const retainUntilDate = new Date(Date.now() + RETENTION_YEARS * 365 * 24 * 60 * 60 * 1000);
  const retainUntil = retainUntilDate.toISOString();

  const iv = crypto.randomBytes(12);
  const aad = Buffer.from(`${id}|${siteId}|${category || 'EOR_EVIDENCE'}|v${activeKey.version}`, 'utf8');
  const keyBuf = Buffer.from(activeKey.keyHex, 'hex');
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv);
  cipher.setAAD(aad);

  const plaintext = typeof content === 'string' ? content : JSON.stringify(content);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const record = {
    id,
    siteId,
    title: String(title || 'Untitled EoR Geotechnical / OT Artifact'),
    category: String(category || 'EOR_EVIDENCE'),
    classification: String(classification || 'EOR_CONFIDENTIAL'),
    keyVersion: activeKey.version,
    algorithm: 'AES-256-GCM',
    ivHex: iv.toString('hex'),
    authTagHex: authTag.toString('hex'),
    ciphertextB64: encrypted.toString('base64'),
    aadString: aad.toString('utf8'),
    plaintextSha256: sha256Hex(plaintext),
    byteLength: Buffer.byteLength(plaintext, 'utf8'),
    retentionYears: RETENTION_YEARS,
    retainUntil,
    legalHold: false,
    legalHoldReason: null,
    shredded: false,
    shreddedAt: null,
    createdBy: actor ? actor.id : 'system',
    createdAt,
  };

  if (!Array.isArray(state.vaultItems)) state.vaultItems = [];
  state.vaultItems.push(record);
  return sanitizeVaultMetadata(record);
}

function sanitizeVaultMetadata(rec) {
  return {
    id: rec.id,
    siteId: rec.siteId,
    title: rec.title,
    category: rec.category,
    classification: rec.classification,
    keyVersion: rec.keyVersion,
    algorithm: rec.algorithm,
    plaintextSha256: rec.plaintextSha256,
    byteLength: rec.byteLength,
    retentionYears: rec.retentionYears,
    retainUntil: rec.retainUntil,
    legalHold: rec.legalHold,
    legalHoldReason: rec.legalHoldReason,
    shredded: rec.shredded,
    shreddedAt: rec.shreddedAt,
    createdBy: rec.createdBy,
    createdAt: rec.createdAt,
  };
}

function decryptVaultItem(state, id) {
  const rec = (state.vaultItems || []).find((x) => x.id === id);
  if (!rec) {
    const err = new Error(`Vault artifact "${id}" not found`);
    err.status = 404;
    err.code = 'VAULT_NOT_FOUND';
    throw err;
  }
  if (rec.shredded) {
    const err = new Error(`Vault artifact "${id}" has been cryptographically shredded`);
    err.status = 410;
    err.code = 'VAULT_SHREDDED';
    throw err;
  }
  const ring = ensureVaultKeyring(state);
  const keyRec = ring.find((k) => k.version === rec.keyVersion);
  if (!keyRec) {
    const err = new Error(`Vault key version ${rec.keyVersion} unavailable`);
    err.status = 500;
    err.code = 'VAULT_KEY_MISSING';
    throw err;
  }

  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    Buffer.from(keyRec.keyHex, 'hex'),
    Buffer.from(rec.ivHex, 'hex')
  );
  decipher.setAAD(Buffer.from(rec.aadString, 'utf8'));
  decipher.setAuthTag(Buffer.from(rec.authTagHex, 'hex'));

  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(rec.ciphertextB64, 'base64')),
    decipher.final(),
  ]).toString('utf8');

  return {
    metadata: sanitizeVaultMetadata(rec),
    content: decrypted,
    integrityMatch: sha256Hex(decrypted) === rec.plaintextSha256,
  };
}

function rotateVaultMasterKey(state, actor) {
  const ring = ensureVaultKeyring(state);
  const currentActive = getActiveVaultKey(state);
  const nextVersion = Math.max(...ring.map((k) => k.version)) + 1;
  currentActive.status = 'PREVIOUS';
  currentActive.rotatedAt = new Date().toISOString();

  const newKey = {
    version: nextVersion,
    keyHex: crypto.randomBytes(32).toString('hex'),
    status: 'ACTIVE',
    createdAt: new Date().toISOString(),
    rotatedBy: actor ? actor.id : 'system',
  };
  ring.unshift(newKey);

  let reEncryptedCount = 0;
  for (const rec of state.vaultItems || []) {
    if (rec.shredded) continue;
    const oldKey = ring.find((k) => k.version === rec.keyVersion);
    if (!oldKey) continue;
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      Buffer.from(oldKey.keyHex, 'hex'),
      Buffer.from(rec.ivHex, 'hex')
    );
    decipher.setAAD(Buffer.from(rec.aadString, 'utf8'));
    decipher.setAuthTag(Buffer.from(rec.authTagHex, 'hex'));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(rec.ciphertextB64, 'base64')),
      decipher.final(),
    ]).toString('utf8');

    const newIv = crypto.randomBytes(12);
    const newAad = Buffer.from(`${rec.id}|${rec.siteId}|${rec.category}|v${newKey.version}`, 'utf8');
    const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(newKey.keyHex, 'hex'), newIv);
    cipher.setAAD(newAad);
    const enc = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);

    rec.keyVersion = newKey.version;
    rec.ivHex = newIv.toString('hex');
    rec.authTagHex = cipher.getAuthTag().toString('hex');
    rec.ciphertextB64 = enc.toString('base64');
    rec.aadString = newAad.toString('utf8');
    reEncryptedCount++;
  }

  return { newKeyVersion: newKey.version, reEncryptedCount };
}

function setVaultLegalHold(state, id, enabled, reason, actor) {
  const rec = (state.vaultItems || []).find((x) => x.id === id);
  if (!rec) {
    const err = new Error(`Vault artifact "${id}" not found`);
    err.status = 404;
    err.code = 'VAULT_NOT_FOUND';
    throw err;
  }
  rec.legalHold = Boolean(enabled);
  rec.legalHoldReason = rec.legalHold ? String(reason || 'MSHA/GISTM Regulatory Preservation Hold') : null;
  rec.legalHoldUpdatedBy = actor ? actor.id : 'system';
  rec.legalHoldUpdatedAt = new Date().toISOString();
  return sanitizeVaultMetadata(rec);
}

function shredVaultItem(state, id, actor) {
  const rec = (state.vaultItems || []).find((x) => x.id === id);
  if (!rec) {
    const err = new Error(`Vault artifact "${id}" not found`);
    err.status = 404;
    err.code = 'VAULT_NOT_FOUND';
    throw err;
  }
  if (rec.legalHold) {
    const err = new Error(`Cannot crypto-shred vault artifact "${id}" under active Legal Hold`);
    err.status = 409;
    err.code = 'LEGAL_HOLD_ACTIVE';
    throw err;
  }
  rec.shredded = true;
  rec.shreddedAt = new Date().toISOString();
  rec.shreddedBy = actor ? actor.id : 'system';
  rec.ciphertextB64 = '';
  rec.ivHex = '';
  rec.authTagHex = '';
  return sanitizeVaultMetadata(rec);
}

module.exports = {
  RETENTION_YEARS,
  ensureVaultKeyring,
  getActiveVaultKey,
  encryptVaultItem,
  sanitizeVaultMetadata,
  decryptVaultItem,
  rotateVaultMasterKey,
  setVaultLegalHold,
  shredVaultItem,
};
