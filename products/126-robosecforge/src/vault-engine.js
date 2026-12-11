'use strict';

const crypto = require('node:crypto');
const { randomId, sha256Hex } = require('./security');

const MIN_ANNEX_IV_RETENTION_MONTHS = 120; // EU 2023/1230 Art. 10(3): true calendar 10-year (120-month) Technical File retention floor

function addUtcMonths(baseMs, months) {
  const d = new Date(baseMs);
  const origDay = d.getUTCDate();
  d.setUTCDate(1);
  d.setUTCMonth(d.getUTCMonth() + months);
  const lastDayOfTargetMonth = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 0)).getUTCDate();
  d.setUTCDate(Math.min(origDay, lastDayOfTargetMonth));
  return d.getTime();
}

function computeVaultAad(rec) {
  if (rec.aadVersion === 2 || rec.aadVersion === undefined) {
    return `${rec.id}|${rec.cellId}|${rec.robotRegion}|${rec.artifactType}`;
  }
  return `${rec.id}|${rec.cellId}|${rec.artifactType}`;
}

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
  const recordId = randomId('rbv');
  const cellId = String(input.cellId || 'global');
  const robotRegion = String(input.robotRegion || 'EU_MACHINERY_2023_1230').toUpperCase();
  const artifactType = String(input.artifactType || 'EU_2023_1230_ANNEX_IV_TECH_FILE').toUpperCase();
  const title = String(input.title || 'EU Machinery Regulation Annex IV Technical File & Safety-PLC Evidence').trim();
  const plaintext = typeof input.content === 'string' ? input.content : JSON.stringify(input.content || {});
  const aadVersion = 2;
  const aad = computeVaultAad({ id: recordId, cellId, robotRegion, artifactType, aadVersion });

  const dek = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(plaintext, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();

  const wrappedDek = wrapDek(dek, kek.materialHex, `DEK|${aad}`);
  // EU Machinery Regulation (EU 2023/1230) Art. 10(3) mandates full 10-year (120-calendar-month) Technical File retention
  const parsedMonths = Number(input.retentionMonths);
  const retentionMonths = Number.isFinite(parsedMonths)
    ? Math.max(MIN_ANNEX_IV_RETENTION_MONTHS, Math.floor(parsedMonths))
    : MIN_ANNEX_IV_RETENTION_MONTHS;
  const nowMs = Date.now();
  const createdAt = new Date(nowMs).toISOString();
  const statutoryFloorMs = addUtcMonths(nowMs, retentionMonths);
  const requestedUntilMs = input.retentionUntil ? new Date(input.retentionUntil).getTime() : NaN;
  // Never allow backdated retentionUntil to undercut the 10-year EU 2023/1230 statutory retention floor
  const effectiveUntilMs =
    Number.isFinite(requestedUntilMs) && requestedUntilMs > statutoryFloorMs ? requestedUntilMs : statutoryFloorMs;
  const retentionUntil = new Date(effectiveUntilMs).toISOString();

  const rec = {
    id: recordId,
    cellId,
    robotRegion,
    artifactType,
    title,
    annexIvProtected: true,
    sha256: sha256Hex(plaintext),
    byteLength: Buffer.byteLength(plaintext, 'utf8'),
    kekId: kek.id,
    aadVersion,
    aad,
    ivHex: iv.toString('hex'),
    tagHex: tag.toString('hex'),
    ciphertextHex: ciphertext.toString('hex'),
    wrappedDek,
    legalHold: Boolean(input.legalHold),
    legalHoldReason: input.legalHold
      ? String(input.legalHoldReason || 'EU Market Surveillance Authority / OSHA Legal Hold')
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
    cellId: rec.cellId,
    robotRegion: rec.robotRegion,
    artifactType: rec.artifactType,
    title: rec.title,
    annexIvProtected: Boolean(rec.annexIvProtected),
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
    const err = new Error(`Technical File vault document "${recordId}" not found`);
    err.status = 404;
    err.code = 'VAULT_NOT_FOUND';
    throw err;
  }
  if (rec.shredded) {
    const err = new Error(`Technical File vault document "${recordId}" was cryptographically shredded`);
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
    // Recompute expected AAD from live record metadata (id, cellId, robotRegion, artifactType)
    // so tampering with metadata fields in state fails AES-256-GCM authentication
    const expectedAad = rec.aadVersion === 2
      ? computeVaultAad(rec)
      : `${rec.id}|${rec.cellId}|${rec.artifactType}`;
    const dek = unwrapDek(rec.wrappedDek, kek.materialHex, `DEK|${expectedAad}`);
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      dek,
      Buffer.from(rec.ivHex, 'hex')
    );
    decipher.setAAD(Buffer.from(expectedAad, 'utf8'));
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
    const err = new Error('AES-256-GCM authentication failed — Annex IV Technical File vault tamper detected');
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
    const expectedAad = rec.aadVersion === 2
      ? computeVaultAad(rec)
      : `${rec.id}|${rec.cellId}|${rec.artifactType}`;
    const dek = unwrapDek(rec.wrappedDek, oldKek.materialHex, `DEK|${expectedAad}`);
    rec.wrappedDek = wrapDek(dek, newMaterialHex, `DEK|${expectedAad}`);
    rec.kekId = newKekId;
    rewrapped += 1;
  }
  return { oldKekId, newKekId, rewrapped };
}

function setVaultLegalHold(state, recordId, hold, reason) {
  const vault = ensureVaultKeys(state);
  const rec = vault.records.find((r) => r.id === recordId);
  if (!rec) {
    const err = new Error(`Technical File vault document "${recordId}" not found`);
    err.status = 404;
    err.code = 'VAULT_NOT_FOUND';
    throw err;
  }
  if (rec.shredded) {
    const err = new Error(`Technical File vault document "${recordId}" already shredded`);
    err.status = 410;
    err.code = 'VAULT_SHREDDED';
    throw err;
  }
  rec.legalHold = Boolean(hold);
  rec.legalHoldReason = rec.legalHold
    ? String(reason || 'EU Market Surveillance Authority / OSHA Legal Hold')
    : null;
  return sanitizeVaultMeta(rec);
}

function shredVaultDocument(state, recordId, options = {}) {
  const vault = ensureVaultKeys(state);
  const rec = vault.records.find((r) => r.id === recordId);
  if (!rec) {
    const err = new Error(`Technical File vault document "${recordId}" not found`);
    err.status = 404;
    err.code = 'VAULT_NOT_FOUND';
    throw err;
  }
  if (rec.shredded) {
    const err = new Error(`Technical File vault document "${recordId}" already shredded`);
    err.status = 410;
    err.code = 'VAULT_SHREDDED';
    throw err;
  }
  if (rec.legalHold) {
    const err = new Error('Cannot shred Annex IV Technical File under Market Surveillance Legal Hold');
    err.status = 409;
    err.code = 'LEGAL_HOLD_ACTIVE';
    throw err;
  }
  const retentionActive = new Date(rec.retentionUntil).getTime() > Date.now();
  if (retentionActive) {
    if (!options.overrideAuthorized) {
      const err = new Error(
        `Cannot shred Annex IV Technical File before EU 2023/1230 10-year statutory retention expiry (${rec.retentionUntil}) without verified statutory e-Signature override`
      );
      err.status = 409;
      err.code = 'RETENTION_ACTIVE';
      throw err;
    }
    rec.statutoryOverrideReason = String(options.overrideReason || '').trim();
    rec.statutoryOverrideEsig = options.overrideEsig || null;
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
  MIN_ANNEX_IV_RETENTION_MONTHS,
  addUtcMonths,
  computeVaultAad,
  ensureVaultKeys,
  storeVaultDocument,
  sanitizeVaultMeta,
  decryptVaultDocument,
  rotateVaultKek,
  setVaultLegalHold,
  shredVaultDocument,
};
