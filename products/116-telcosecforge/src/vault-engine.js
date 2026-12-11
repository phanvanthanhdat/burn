'use strict';

const crypto = require('node:crypto');
const { randomId, sha256Hex } = require('./security');

function ensureVaultKeys(state) {
  if (!state.vault) {
    state.vault = {
      activeKekId: null,
      keks: {},
      records: [],
    };
  }
  if (!state.vault.activeKekId || !state.vault.keks[state.vault.activeKekId]) {
    const kekId = randomId('kek');
    state.vault.keks[kekId] = {
      id: kekId,
      materialHex: crypto.randomBytes(32).toString('hex'),
      createdAt: new Date().toISOString(),
      status: 'ACTIVE',
    };
    state.vault.activeKekId = kekId;
  }
  return state.vault;
}

function wrapDek(dekBuf, kekHex, aadText) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(kekHex, 'hex'), iv);
  cipher.setAAD(Buffer.from(aadText, 'utf8'));
  const enc = Buffer.concat([cipher.update(dekBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    ivHex: iv.toString('hex'),
    tagHex: tag.toString('hex'),
    ciphertextHex: enc.toString('hex'),
  };
}

function unwrapDek(wrapped, kekHex, aadText) {
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    Buffer.from(kekHex, 'hex'),
    Buffer.from(wrapped.ivHex, 'hex')
  );
  decipher.setAAD(Buffer.from(aadText, 'utf8'));
  decipher.setAuthTag(Buffer.from(wrapped.tagHex, 'hex'));
  return Buffer.concat([
    decipher.update(Buffer.from(wrapped.ciphertextHex, 'hex')),
    decipher.final(),
  ]);
}

function storeVaultDocument(state, input, actor) {
  const vault = ensureVaultKeys(state);
  const kek = vault.keks[vault.activeKekId];
  const recordId = randomId('tsv');
  const networkId = String(input.networkId || 'global');
  const telcoRegion = String(input.telcoRegion || 'UK_OFCOM_TSA').toUpperCase();
  const artifactType = String(input.artifactType || 'OFCOM_TSA_HRV_DOSSIER').toUpperCase();
  const title = String(input.title || 'UK TSA / EU 5G / FCC CPNI Regulatory Evidence').trim();
  const plaintext = typeof input.content === 'string' ? input.content : JSON.stringify(input.content || {});
  const aad = `${recordId}|${networkId}|${artifactType}`;

  const dek = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(plaintext, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();

  const wrappedDek = wrapDek(dek, kek.materialHex, `DEK|${aad}`);
  // UK TSA 2021 / EU NIS2 / US FCC CPNI multi-cycle enforcement evidence retention: minimum 120 months (10 years)
  const retentionMonths = Number.isFinite(Number(input.retentionMonths))
    ? Math.max(120, Number(input.retentionMonths))
    : 120;
  const createdAt = new Date().toISOString();
  const retentionUntil =
    input.retentionUntil ||
    new Date(Date.now() + retentionMonths * 30 * 24 * 3600 * 1000).toISOString();

  const rec = {
    id: recordId,
    networkId,
    telcoRegion,
    artifactType,
    title,
    regulatoryProtected: true,
    sha256: sha256Hex(plaintext),
    byteLength: Buffer.byteLength(plaintext, 'utf8'),
    kekId: kek.id,
    aad,
    ivHex: iv.toString('hex'),
    tagHex: tag.toString('hex'),
    ciphertextHex: ciphertext.toString('hex'),
    wrappedDek,
    legalHold: Boolean(input.legalHold),
    legalHoldReason: input.legalHold
      ? String(input.legalHoldReason || 'Ofcom TSA / EU NIS2 / FCC Enforcement Legal Hold')
      : null,
    retentionMonths,
    retentionUntil,
    shredded: false,
    shreddedAt: null,
    createdBy: actor ? actor.id : 'system',
    createdAt,
  };

  vault.records.unshift(rec);
  return sanitizeVaultMeta(rec);
}

function sanitizeVaultMeta(rec) {
  return {
    id: rec.id,
    networkId: rec.networkId,
    telcoRegion: rec.telcoRegion,
    artifactType: rec.artifactType,
    title: rec.title,
    regulatoryProtected: Boolean(rec.regulatoryProtected),
    sha256: rec.sha256,
    byteLength: rec.byteLength,
    kekId: rec.kekId,
    legalHold: rec.legalHold,
    legalHoldReason: rec.legalHoldReason,
    retentionMonths: rec.retentionMonths,
    retentionUntil: rec.retentionUntil,
    shredded: rec.shredded,
    shreddedAt: rec.shreddedAt,
    createdBy: rec.createdBy,
    createdAt: rec.createdAt,
  };
}

function decryptVaultDocument(state, recordId) {
  const vault = ensureVaultKeys(state);
  const rec = vault.records.find((r) => r.id === recordId);
  if (!rec) {
    const err = new Error(`Telecom regulatory vault document "${recordId}" not found`);
    err.status = 404;
    err.code = 'VAULT_NOT_FOUND';
    throw err;
  }
  if (rec.shredded) {
    const err = new Error(`Telecom regulatory vault document "${recordId}" was cryptographically shredded`);
    err.status = 410;
    err.code = 'VAULT_SHREDDED';
    throw err;
  }
  const kek = vault.keks[rec.kekId];
  if (!kek) {
    const err = new Error(`KEK "${rec.kekId}" unavailable`);
    err.status = 422;
    err.code = 'VAULT_TAMPER_DETECTED';
    throw err;
  }
  try {
    const dek = unwrapDek(rec.wrappedDek, kek.materialHex, `DEK|${rec.aad}`);
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      dek,
      Buffer.from(rec.ivHex, 'hex')
    );
    decipher.setAAD(Buffer.from(rec.aad, 'utf8'));
    decipher.setAuthTag(Buffer.from(rec.tagHex, 'hex'));
    const plain = Buffer.concat([
      decipher.update(Buffer.from(rec.ciphertextHex, 'hex')),
      decipher.final(),
    ]).toString('utf8');
    if (sha256Hex(plain) !== rec.sha256) {
      throw new Error('Digest mismatch');
    }
    return {
      ...sanitizeVaultMeta(rec),
      content: plain,
    };
  } catch {
    const err = new Error('AES-256-GCM authentication failed — telecom regulatory vault tamper detected');
    err.status = 422;
    err.code = 'VAULT_TAMPER_DETECTED';
    throw err;
  }
}

function rotateVaultKek(state, actor) {
  const vault = ensureVaultKeys(state);
  const oldKekId = vault.activeKekId;
  const newKekId = randomId('kek');
  const newMaterialHex = crypto.randomBytes(32).toString('hex');
  vault.keks[newKekId] = {
    id: newKekId,
    materialHex: newMaterialHex,
    createdAt: new Date().toISOString(),
    createdBy: actor ? actor.id : 'system',
    status: 'ACTIVE',
  };
  if (vault.keks[oldKekId]) {
    vault.keks[oldKekId].status = 'ROTATED';
  }
  vault.activeKekId = newKekId;

  let rewrapped = 0;
  for (const rec of vault.records) {
    if (rec.shredded) continue;
    const oldKek = vault.keks[rec.kekId];
    if (!oldKek) continue;
    const dek = unwrapDek(rec.wrappedDek, oldKek.materialHex, `DEK|${rec.aad}`);
    rec.wrappedDek = wrapDek(dek, newMaterialHex, `DEK|${rec.aad}`);
    rec.kekId = newKekId;
    rewrapped += 1;
  }
  return { oldKekId, newKekId, rewrapped };
}

function setVaultLegalHold(state, recordId, hold, reason) {
  const vault = ensureVaultKeys(state);
  const rec = vault.records.find((r) => r.id === recordId);
  if (!rec) {
    const err = new Error(`Telecom regulatory vault document "${recordId}" not found`);
    err.status = 404;
    err.code = 'VAULT_NOT_FOUND';
    throw err;
  }
  if (rec.shredded) {
    const err = new Error(`Telecom regulatory vault document "${recordId}" already shredded`);
    err.status = 410;
    err.code = 'VAULT_SHREDDED';
    throw err;
  }
  rec.legalHold = Boolean(hold);
  rec.legalHoldReason = rec.legalHold
    ? String(reason || 'Ofcom TSA / EU NIS2 / FCC Enforcement Legal Hold')
    : null;
  return sanitizeVaultMeta(rec);
}

function shredVaultDocument(state, recordId, options = {}) {
  const vault = ensureVaultKeys(state);
  const rec = vault.records.find((r) => r.id === recordId);
  if (!rec) {
    const err = new Error(`Telecom regulatory vault document "${recordId}" not found`);
    err.status = 404;
    err.code = 'VAULT_NOT_FOUND';
    throw err;
  }
  if (rec.shredded) {
    const err = new Error(`Telecom regulatory vault document "${recordId}" already shredded`);
    err.status = 410;
    err.code = 'VAULT_SHREDDED';
    throw err;
  }
  if (rec.legalHold) {
    const err = new Error('Cannot shred telecom regulatory document under Ofcom / NIS2 / FCC Legal Hold');
    err.status = 409;
    err.code = 'LEGAL_HOLD_ACTIVE';
    throw err;
  }
  const forceExpiredCheck = !options.overrideRetention;
  if (forceExpiredCheck && new Date(rec.retentionUntil).getTime() > Date.now()) {
    const err = new Error(
      `Cannot shred telecom regulatory document before 10-year statutory retention expiry (${rec.retentionUntil})`
    );
    err.status = 409;
    err.code = 'RETENTION_ACTIVE';
    throw err;
  }
  rec.ciphertextHex = '';
  rec.wrappedDek = null;
  rec.ivHex = '';
  rec.tagHex = '';
  rec.shredded = true;
  rec.shreddedAt = new Date().toISOString();
  return sanitizeVaultMeta(rec);
}

module.exports = {
  ensureVaultKeys,
  storeVaultDocument,
  sanitizeVaultMeta,
  decryptVaultDocument,
  rotateVaultKek,
  setVaultLegalHold,
  shredVaultDocument,
};
