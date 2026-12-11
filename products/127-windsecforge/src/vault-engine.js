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
  return { ivHex: iv.toString('hex'), tagHex: cipher.getAuthTag().toString('hex'), ciphertextHex: enc.toString('hex') };
}

function unwrapDek(wrapped, kekHex, aadText) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', Buffer.from(kekHex, 'hex'), Buffer.from(wrapped.ivHex, 'hex'));
  decipher.setAAD(Buffer.from(aadText, 'utf8'));
  decipher.setAuthTag(Buffer.from(wrapped.tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(wrapped.ciphertextHex, 'hex')), decipher.final()]);
}

function sanitizeVaultMeta(rec) {
  return {
    id: rec.id,
    farmId: rec.farmId,
    gridZone: rec.gridZone,
    artifactType: rec.artifactType,
    title: rec.title,
    nis2NercProtected: Boolean(rec.nis2NercProtected),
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

function buildVaultAad(rec) {
  return `${rec.id}|${rec.farmId}|${rec.gridZone}|${rec.artifactType}`;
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
  const recordId = randomId('wsv');
  const farmId = String(input.farmId || 'global');
  const gridZone = String(input.gridZone || 'NORTH_SEA_OFFSHORE').toUpperCase();
  const artifactType = String(input.artifactType || 'IEC61400_SCADA_EVIDENCE').toUpperCase();
  const title = String(input.title || 'IEC 61400-25 / EU NIS2 / NERC CIP Wind Farm OT Evidence').trim();
  const plaintext = typeof input.content === 'string' ? input.content : JSON.stringify(input.content || {});
  const aad = buildVaultAad({ id: recordId, farmId, gridZone, artifactType });

  const dek = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(plaintext, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();
  const wrappedDek = wrapDek(dek, kek.materialHex, `DEK|${aad}`);

  // EU NIS2 / CER / ENTSO-E NCCS & NERC CIP: true calendar 10-year (>=3,652-day, 120-month) mandatory grid OT evidence retention floor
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
    farmId,
    gridZone,
    artifactType,
    title,
    nis2NercProtected: true,
    sha256: sha256Hex(plaintext),
    byteLength: Buffer.byteLength(plaintext, 'utf8'),
    kekId: kek.id,
    aad,
    ivHex: iv.toString('hex'),
    tagHex: tag.toString('hex'),
    ciphertextHex: ciphertext.toString('hex'),
    wrappedDek,
    legalHold: Boolean(input.legalHold),
    legalHoldReason: input.legalHold ? String(input.legalHoldReason || 'EU NIS2 / NERC CIP Regulatory Legal Hold') : null,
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

function decryptVaultDocument(state, recordId) {
  const vault = ensureVaultKeys(state);
  const rec = vault.records.find((r) => r.id === recordId);
  if (!rec) {
    const err = new Error(`WindSec vault document "${recordId}" not found`);
    err.status = 404;
    err.code = 'VAULT_NOT_FOUND';
    throw err;
  }
  if (rec.shredded) {
    const err = new Error(`WindSec vault document "${recordId}" was cryptographically shredded`);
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
    const err = new Error('AES-256-GCM authentication failed — wind OT vault tamper detected');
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
    const err = new Error(`WindSec vault document "${recordId}" not found`);
    err.status = 404;
    err.code = 'VAULT_NOT_FOUND';
    throw err;
  }
  if (rec.shredded) {
    const err = new Error(`WindSec vault document "${recordId}" already shredded`);
    err.status = 410;
    err.code = 'VAULT_SHREDDED';
    throw err;
  }
  rec.legalHold = Boolean(hold);
  rec.legalHoldReason = rec.legalHold ? String(reason || 'TSO / NIS2 / FERC Enforcement Legal Hold') : null;
  return sanitizeVaultMeta(rec);
}

function shredVaultDocument(state, recordId, options = {}) {
  const vault = ensureVaultKeys(state);
  const rec = vault.records.find((r) => r.id === recordId);
  if (!rec) {
    const err = new Error(`WindSec vault document "${recordId}" not found`);
    err.status = 404;
    err.code = 'VAULT_NOT_FOUND';
    throw err;
  }
  if (rec.shredded) {
    const err = new Error(`WindSec vault document "${recordId}" already shredded`);
    err.status = 410;
    err.code = 'VAULT_SHREDDED';
    throw err;
  }
  if (rec.legalHold) {
    const err = new Error(`WindSec vault document "${recordId}" is under NIS2/NERC legal hold`);
    err.status = 409;
    err.code = 'VAULT_LEGAL_HOLD';
    throw err;
  }
  const retMs = new Date(rec.retentionUntil).getTime();
  if (Number.isFinite(retMs) && retMs > Date.now()) {
    if (!options.overrideRetention) {
      const err = new Error(`WindSec vault document "${recordId}" is within mandatory 10-year NIS2/NERC retention floor`);
      err.status = 409;
      err.code = 'VAULT_RETENTION_ACTIVE';
      throw err;
    }
    if (!options.esigReceipt || options.esigReceipt.signatureMeaning !== 'WIND_OT_STATUTORY_SHRED_OVERRIDE') {
      const err = new Error('Statutory retention shred override requires 2FA e-Sig meaning WIND_OT_STATUTORY_SHRED_OVERRIDE');
      err.status = 401;
      err.code = 'ESIG_REAUTH_FAILED';
      throw err;
    }
  }
  rec.ciphertextHex = '';
  rec.tagHex = '';
  rec.ivHex = '';
  rec.wrappedDek = null;
  rec.shredded = true;
  rec.shreddedAt = new Date().toISOString();
  rec.shredOverrideEsig = options.esigReceipt || null;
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
