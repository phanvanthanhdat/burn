'use strict';

const crypto = require('node:crypto');
const { randomId, sha256Hex, actorLabel, scrubPciPan, appendAudit } = require('./security');

function ensureVaultState(state) {
  if (!state.vault) {
    state.vault = {
      activeKekId: 'kek_v1',
      keks: {
        kek_v1: crypto.randomBytes(32).toString('hex'),
      },
      artifacts: [],
    };
  }
  return state.vault;
}

function wrapDek(kekHex, dekBuf, aadStr) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(kekHex, 'hex'), iv);
  cipher.setAAD(Buffer.from(`${aadStr}:dek`, 'utf8'));
  const enc = Buffer.concat([cipher.update(dekBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    iv: iv.toString('base64'),
    ciphertext: enc.toString('base64'),
    authTag: tag.toString('base64'),
  };
}

function unwrapDek(kekHex, wrapped, aadStr) {
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    Buffer.from(kekHex, 'hex'),
    Buffer.from(wrapped.iv, 'base64')
  );
  decipher.setAAD(Buffer.from(`${aadStr}:dek`, 'utf8'));
  decipher.setAuthTag(Buffer.from(wrapped.authTag, 'base64'));
  return Buffer.concat([
    decipher.update(Buffer.from(wrapped.ciphertext, 'base64')),
    decipher.final(),
  ]);
}

function sanitizeArtifactMeta(a) {
  return {
    id: a.id,
    title: a.title,
    category: a.category,
    disputeId: a.disputeId,
    merchantId: a.merchantId,
    kekId: a.kekId,
    plaintextSha256: a.plaintextSha256,
    byteLength: a.byteLength,
    pciPanScrubbed: Boolean(a.pciPanScrubbed),
    legalHold: a.legalHold,
    legalHoldReason: a.legalHoldReason,
    shredded: a.shredded,
    shreddedAt: a.shreddedAt,
    metadata: a.metadata,
    createdAt: a.createdAt,
    createdBy: a.createdBy,
    accessCount: a.accessCount,
  };
}

function storeVaultArtifact(
  state,
  { title, category = 'cardholder_evidence', disputeId = 'GLOBAL', merchantId = 'GLOBAL', plaintext, legalHold = false, metadata = {} },
  actor
) {
  const vault = ensureVaultState(state);
  if (!title || typeof plaintext !== 'string' || plaintext.length === 0) {
    const err = new Error('Vault artifact requires title and non-empty plaintext.');
    err.status = 400;
    err.code = 'INVALID_VAULT_PAYLOAD';
    throw err;
  }

  // Automatic PCI-DSS PAN hygiene: never persist raw Luhn-valid 13-19 digit PANs even in encrypted evidence
  const scrubbedPlaintext = scrubPciPan(plaintext);
  const pciPanScrubbed = scrubbedPlaintext !== plaintext;

  const id = randomId('vlt', 6);
  const aad = `chargebackforge:vault:v1:${id}:${category}:${disputeId}`;
  const dek = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const enc = Buffer.concat([cipher.update(Buffer.from(scrubbedPlaintext, 'utf8')), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const kekId = vault.activeKekId;
  const wrappedDek = wrapDek(vault.keks[kekId], dek, aad);

  const artifact = {
    id,
    title: String(title),
    category: String(category),
    disputeId: String(disputeId),
    merchantId: String(merchantId),
    aad,
    kekId,
    wrappedDek,
    iv: iv.toString('base64'),
    ciphertext: enc.toString('base64'),
    authTag: authTag.toString('base64'),
    plaintextSha256: sha256Hex(scrubbedPlaintext),
    byteLength: Buffer.byteLength(scrubbedPlaintext, 'utf8'),
    pciPanScrubbed,
    legalHold: Boolean(legalHold),
    legalHoldReason: legalHold ? 'Card-Network 540-Day Arbitration & Pre-Arbitration Legal Hold' : null,
    shredded: false,
    shreddedAt: null,
    metadata,
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
    accessCount: 0,
  };

  vault.artifacts.push(artifact);
  appendAudit(state, {
    actor,
    action: 'VAULT_ARTIFACT_STORED',
    resourceType: 'vault_artifact',
    resourceId: id,
    details: {
      title: artifact.title,
      category: artifact.category,
      disputeId: artifact.disputeId,
      kekId,
      pciPanScrubbed,
      legalHold: artifact.legalHold,
    },
  });

  return sanitizeArtifactMeta(artifact);
}

function listVaultArtifacts(state) {
  const vault = ensureVaultState(state);
  return vault.artifacts.map(sanitizeArtifactMeta);
}

function decryptVaultArtifact(state, artifactId, { reason }, actor) {
  const vault = ensureVaultState(state);
  const artifact = vault.artifacts.find((a) => a.id === artifactId);
  if (!artifact) {
    const err = new Error(`Vault artifact not found: ${artifactId}`);
    err.status = 404;
    err.code = 'VAULT_ARTIFACT_NOT_FOUND';
    throw err;
  }
  if (artifact.shredded) {
    const err = new Error('Vault artifact has been irreversibly crypto-shredded.');
    err.status = 410;
    err.code = 'ARTIFACT_SHREDDED';
    throw err;
  }
  if (!reason || String(reason).trim().length < 5) {
    const err = new Error('Mandatory audit reason (>= 5 characters) required to decrypt evidence vault artifact.');
    err.status = 400;
    err.code = 'DECRYPT_REASON_REQUIRED';
    throw err;
  }

  const kekHex = vault.keks[artifact.kekId];
  if (!kekHex) {
    const err = new Error(`KEK missing for artifact: ${artifact.kekId}`);
    err.status = 500;
    err.code = 'KEK_MISSING';
    throw err;
  }

  try {
    const dek = unwrapDek(kekHex, artifact.wrappedDek, artifact.aad);
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      dek,
      Buffer.from(artifact.iv, 'base64')
    );
    decipher.setAAD(Buffer.from(artifact.aad, 'utf8'));
    decipher.setAuthTag(Buffer.from(artifact.authTag, 'base64'));
    const plainBuf = Buffer.concat([
      decipher.update(Buffer.from(artifact.ciphertext, 'base64')),
      decipher.final(),
    ]);
    const plaintext = plainBuf.toString('utf8');
    if (sha256Hex(plaintext) !== artifact.plaintextSha256) {
      throw new Error('PLAINTEXT_DIGEST_MISMATCH');
    }

    artifact.accessCount += 1;
    appendAudit(state, {
      actor,
      action: 'VAULT_ARTIFACT_DECRYPTED',
      resourceType: 'vault_artifact',
      resourceId: artifact.id,
      details: { reason: String(reason).trim(), accessCount: artifact.accessCount },
    });

    return {
      ...sanitizeArtifactMeta(artifact),
      plaintext,
    };
  } catch (cryptoErr) {
    const err = new Error(`AES-256-GCM AAD integrity verification failed: ${cryptoErr.message}`);
    err.status = 422;
    err.code = 'VAULT_INTEGRITY_ERROR';
    throw err;
  }
}

function setLegalHold(state, artifactId, { legalHold, reason = '' }, actor) {
  const vault = ensureVaultState(state);
  const artifact = vault.artifacts.find((a) => a.id === artifactId);
  if (!artifact) {
    const err = new Error(`Vault artifact not found: ${artifactId}`);
    err.status = 404;
    err.code = 'VAULT_ARTIFACT_NOT_FOUND';
    throw err;
  }
  artifact.legalHold = Boolean(legalHold);
  artifact.legalHoldReason = artifact.legalHold ? reason || 'Card-Network 540-Day Arbitration Legal Hold' : null;
  appendAudit(state, {
    actor,
    action: artifact.legalHold ? 'VAULT_LEGAL_HOLD_ENABLED' : 'VAULT_LEGAL_HOLD_RELEASED',
    resourceType: 'vault_artifact',
    resourceId: artifact.id,
    details: { legalHold: artifact.legalHold, reason: artifact.legalHoldReason },
  });
  return sanitizeArtifactMeta(artifact);
}

function shredVaultArtifact(state, artifactId, { reason = '' }, actor) {
  const vault = ensureVaultState(state);
  const artifact = vault.artifacts.find((a) => a.id === artifactId);
  if (!artifact) {
    const err = new Error(`Vault artifact not found: ${artifactId}`);
    err.status = 404;
    err.code = 'VAULT_ARTIFACT_NOT_FOUND';
    throw err;
  }
  if (artifact.legalHold) {
    const err = new Error('Cannot crypto-shred evidence artifact while Card-Network Legal Hold is active.');
    err.status = 409;
    err.code = 'LEGAL_HOLD_ACTIVE';
    throw err;
  }
  if (artifact.shredded) {
    const err = new Error('Artifact already crypto-shredded.');
    err.status = 410;
    err.code = 'ARTIFACT_SHREDDED';
    throw err;
  }

  artifact.wrappedDek = null;
  artifact.ciphertext = null;
  artifact.authTag = null;
  artifact.iv = null;
  artifact.shredded = true;
  artifact.shreddedAt = new Date().toISOString();

  appendAudit(state, {
    actor,
    action: 'VAULT_ARTIFACT_CRYPTO_SHREDDED',
    resourceType: 'vault_artifact',
    resourceId: artifact.id,
    details: { reason: reason || 'Post-arbitration PCI/GDPR erasure' },
  });

  return sanitizeArtifactMeta(artifact);
}

function rotateVaultKek(state, actor) {
  const vault = ensureVaultState(state);
  const existingKeys = Object.keys(vault.keks);
  const nextVersion = existingKeys.length + 1;
  const newKekId = `kek_v${nextVersion}`;
  const newKekHex = crypto.randomBytes(32).toString('hex');
  vault.keks[newKekId] = newKekHex;

  let rewrappedCount = 0;
  for (const artifact of vault.artifacts) {
    if (artifact.shredded) continue;
    const oldKekHex = vault.keks[artifact.kekId];
    const dek = unwrapDek(oldKekHex, artifact.wrappedDek, artifact.aad);
    artifact.wrappedDek = wrapDek(newKekHex, dek, artifact.aad);
    artifact.kekId = newKekId;
    rewrappedCount += 1;
  }

  const previousKekId = vault.activeKekId;
  vault.activeKekId = newKekId;

  appendAudit(state, {
    actor,
    action: 'VAULT_KEK_ROTATED',
    resourceType: 'vault',
    resourceId: newKekId,
    details: { previousKekId, newKekId, rewrappedCount },
  });

  return { previousKekId, activeKekId: newKekId, rewrappedCount };
}

module.exports = {
  ensureVaultState,
  storeVaultArtifact,
  listVaultArtifacts,
  decryptVaultArtifact,
  setLegalHold,
  shredVaultArtifact,
  rotateVaultKek,
};
