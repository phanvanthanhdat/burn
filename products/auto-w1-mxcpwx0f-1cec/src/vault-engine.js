'use strict';

const crypto = require('node:crypto');
const { randomId, sha256Hex } = require('./security');

function ensureVaultKeys(state) {
  if (!state.vault) {
    state.vault = { activeKekId: null, keks: {}, records: [] };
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
  return {
    ivHex: iv.toString('hex'),
    tagHex: cipher.getAuthTag().toString('hex'),
    ciphertextHex: enc.toString('hex'),
  };
}

function unwrapDek(wrapped, kekHex, aadText) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', Buffer.from(kekHex, 'hex'), Buffer.from(wrapped.ivHex, 'hex'));
  decipher.setAAD(Buffer.from(aadText, 'utf8'));
  decipher.setAuthTag(Buffer.from(wrapped.tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(wrapped.ciphertextHex, 'hex')), decipher.final()]);
}

function buildVaultAad(rec) {
  return `${rec.id}|${rec.facilityId}|${rec.campusZone}|${rec.artifactType}`;
}

function sanitizeVaultMeta(rec) {
  return {
    id: rec.id,
    facilityId: rec.facilityId,
    campusZone: rec.campusZone,
    artifactType: rec.artifactType,
    title: rec.title,
    nis2EedProtected: Boolean(rec.nis2EedProtected),
    sha256: rec.sha256,
    byteLength: rec.byteLength,
    kekId: rec.kekId,
    legalHold: rec.legalHold,
    legalHoldReason: rec.legalHoldReason,
    retentionMonths: rec.retentionMonths,
    retentionUntil: rec.retentionUntil,
    shredded: rec.shredded,
    shreddedAt: rec.shreddedAt,
    shredOverrideReason: rec.shredOverrideReason || null,
    createdBy: rec.createdBy,
    createdAt: rec.createdAt,
  };
}

function addCalendarMonths(baseDate, months) {
  const d = new Date(baseDate.getTime());
  const wholeYears = Math.floor(months / 12);
  const remMonths = months % 12;
  d.setUTCFullYear(d.getUTCFullYear() + wholeYears);
  d.setUTCMonth(d.getUTCMonth() + remMonths);
  return d;
}

function storeVaultDocument(state, input, actor) {
  const vault = ensureVaultKeys(state);
  const kek = vault.keks[vault.activeKekId];
  const recordId = randomId('dcv');
  const facilityId = String(input.facilityId || 'global');
  const campusZone = String(input.campusZone || 'EU_CENTRAL_CAMPUS').toUpperCase();
  const artifactType = String(input.artifactType || 'EN50600_BMS_EVIDENCE').toUpperCase();
  const title = String(input.title || 'EU NIS2 / EED 2024/1364 Data Center OT Evidence').trim();
  const plaintext = typeof input.content === 'string' ? input.content : JSON.stringify(input.content || {});
  const aad = buildVaultAad({ id: recordId, facilityId, campusZone, artifactType });

  const dek = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(plaintext, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();
  const wrappedDek = wrapDek(dek, kek.materialHex, `DEK|${aad}`);

  // Mandatory 10-year (>=3,652-day, 120 calendar months) EU NIS2 / EED / EN 50600 audit evidence retention floor
  const retentionMonths = Number.isFinite(Number(input.retentionMonths))
    ? Math.max(120, Math.floor(Number(input.retentionMonths)))
    : 120;
  const nowDate = new Date();
  const createdAt = nowDate.toISOString();
  const minFloorDate = addCalendarMonths(nowDate, retentionMonths);
  let retentionUntil = minFloorDate.toISOString();
  if (input.retentionUntil) {
    const requested = new Date(input.retentionUntil);
    if (Number.isFinite(requested.getTime()) && requested.getTime() >= minFloorDate.getTime()) {
      retentionUntil = requested.toISOString();
    }
  }

  const rec = {
    id: recordId,
    facilityId,
    campusZone,
    artifactType,
    title,
    nis2EedProtected: true,
    sha256: sha256Hex(plaintext),
    byteLength: Buffer.byteLength(plaintext, 'utf8'),
    kekId: kek.id,
    aad,
    ivHex: iv.toString('hex'),
    tagHex: tag.toString('hex'),
    ciphertextHex: ciphertext.toString('hex'),
    wrappedDek,
    legalHold: Boolean(input.legalHold),
    legalHoldReason: input.legalHold ? String(input.legalHoldReason || 'EU NIS2 / EED Regulatory Legal Hold') : null,
    retentionMonths,
    retentionUntil,
    shredded: false,
    shreddedAt: null,
    shredOverrideReason: null,
    createdBy: actor ? actor.id : 'system',
    createdAt,
  };

  vault.records.unshift(rec);
  return sanitizeVaultMeta(rec);
}

function decryptVaultDocument(state, recordId) {
  const vault = ensureVaultKeys(state);
  const rec = vault.records.find((r) => r.id === recordId);
  if (!rec) {
    const err = new Error(`DCSec vault document "${recordId}" not found`);
    err.status = 404;
    err.code = 'VAULT_NOT_FOUND';
    throw err;
  }
  if (rec.shredded) {
    const err = new Error(`DCSec vault document "${recordId}" was cryptographically shredded`);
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
    const liveAad = buildVaultAad(rec);
    const dek = unwrapDek(rec.wrappedDek, kek.materialHex, `DEK|${liveAad}`);
    const decipher = crypto.createDecipheriv('aes-256-gcm', dek, Buffer.from(rec.ivHex, 'hex'));
    decipher.setAAD(Buffer.from(liveAad, 'utf8'));
    decipher.setAuthTag(Buffer.from(rec.tagHex, 'hex'));
    const plain = Buffer.concat([
      decipher.update(Buffer.from(rec.ciphertextHex, 'hex')),
      decipher.final(),
    ]).toString('utf8');
    if (sha256Hex(plain) !== rec.sha256) throw new Error('Digest mismatch');
    return { ...sanitizeVaultMeta(rec), content: plain };
  } catch {
    const err = new Error('AES-256-GCM authentication failed — data center OT vault tamper detected');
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
  if (vault.keks[oldKekId]) vault.keks[oldKekId].status = 'ROTATED';
  vault.activeKekId = newKekId;

  let rewrapped = 0;
  for (const rec of vault.records) {
    if (rec.shredded) continue;
    const oldKek = vault.keks[rec.kekId];
    if (!oldKek) continue;
    const liveAad = buildVaultAad(rec);
    const dek = unwrapDek(rec.wrappedDek, oldKek.materialHex, `DEK|${liveAad}`);
    rec.wrappedDek = wrapDek(dek, newMaterialHex, `DEK|${liveAad}`);
    rec.kekId = newKekId;
    rewrapped += 1;
  }
  return { oldKekId, newKekId, rewrapped };
}

function setVaultLegalHold(state, recordId, hold, reason) {
  const vault = ensureVaultKeys(state);
  const rec = vault.records.find((r) => r.id === recordId);
  if (!rec) {
    const err = new Error(`DCSec vault document "${recordId}" not found`);
    err.status = 404;
    err.code = 'VAULT_NOT_FOUND';
    throw err;
  }
  if (rec.shredded) {
    const err = new Error(`DCSec vault document "${recordId}" already shredded`);
    err.status = 410;
    err.code = 'VAULT_SHREDDED';
    throw err;
  }
  rec.legalHold = Boolean(hold);
  rec.legalHoldReason = rec.legalHold ? String(reason || 'EU NIS2 / EED Enforcement Legal Hold') : null;
  return sanitizeVaultMeta(rec);
}

function shredVaultDocument(state, recordId, options = {}) {
  const vault = ensureVaultKeys(state);
  const rec = vault.records.find((r) => r.id === recordId);
  if (!rec) {
    const err = new Error(`DCSec vault document "${recordId}" not found`);
    err.status = 404;
    err.code = 'VAULT_NOT_FOUND';
    throw err;
  }
  if (rec.shredded) {
    const err = new Error(`DCSec vault document "${recordId}" already shredded`);
    err.status = 410;
    err.code = 'VAULT_SHREDDED';
    throw err;
  }
  if (rec.legalHold) {
    const err = new Error(`DCSec vault document "${recordId}" is under regulatory legal hold`);
    err.status = 409;
    err.code = 'VAULT_LEGAL_HOLD';
    throw err;
  }
  const retMs = new Date(rec.retentionUntil).getTime();
  if (Number.isFinite(retMs) && retMs > Date.now() && !options.overrideRetention) {
    const err = new Error(`Vault document "${recordId}" is under mandatory 10-year retention until ${rec.retentionUntil}`);
    err.status = 409;
    err.code = 'VAULT_RETENTION_LOCKED';
    throw err;
  }

  rec.ciphertextHex = '';
  rec.tagHex = '';
  rec.ivHex = '';
  rec.wrappedDek = null;
  rec.shredded = true;
  rec.shreddedAt = new Date().toISOString();
  rec.shredOverrideReason = options.overrideReason || null;
  return sanitizeVaultMeta(rec);
}

module.exports = {
  ensureVaultKeys,
  buildVaultAad,
  sanitizeVaultMeta,
  storeVaultDocument,
  decryptVaultDocument,
  rotateVaultKek,
  setVaultLegalHold,
  shredVaultDocument,
};
