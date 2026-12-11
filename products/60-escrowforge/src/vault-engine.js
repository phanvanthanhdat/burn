'use strict';

const crypto = require('crypto');
const { randomId, sha256Hex, actorLabel, safeTimingEqual } = require('./security');

// --- Pure-JS GF(2^8) Shamir's Secret Sharing (AES polynomial x^8 + x^4 + x^3 + x + 1 = 0x11b) ---
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    // Generator 0x03 in GF(2^8) with primitive polynomial 0x11b
    const hi = x & 0x80;
    let x2 = (x << 1) & 0xff;
    if (hi) x2 ^= 0x1b;
    x = x2 ^ x;
  }
  for (let i = 255; i < 512; i += 1) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function gfDiv(a, b) {
  if (b === 0) throw new Error('Division by zero in GF(256)');
  if (a === 0) return 0;
  return GF_EXP[(GF_LOG[a] + 255 - GF_LOG[b]) % 255];
}

function splitSecretShamir(secretBuf, threshold = 2, totalShares = 3) {
  const buf = Buffer.isBuffer(secretBuf) ? secretBuf : Buffer.from(secretBuf);
  if (threshold < 2 || threshold > totalShares || totalShares > 255) {
    throw new Error('Shamir threshold must satisfy 2 <= threshold <= totalShares <= 255');
  }
  const shareBuffers = Array.from({ length: totalShares }, () => Buffer.alloc(buf.length));
  for (let byteIdx = 0; byteIdx < buf.length; byteIdx += 1) {
    const coeffs = [buf[byteIdx]];
    const rand = crypto.randomBytes(threshold - 1);
    for (let c = 0; c < threshold - 1; c += 1) {
      coeffs.push(rand[c]);
    }
    for (let shareNum = 1; shareNum <= totalShares; shareNum += 1) {
      let y = 0;
      let xPow = 1;
      for (let d = 0; d < coeffs.length; d += 1) {
        y ^= gfMul(coeffs[d], xPow);
        xPow = gfMul(xPow, shareNum);
      }
      shareBuffers[shareNum - 1][byteIdx] = y;
    }
  }
  const labels = ['depositor_custodian', 'escrow_agent_custodian', 'beneficiary_legal_custodian'];
  return shareBuffers.map((sb, idx) => {
    const shareIndex = idx + 1;
    const token = `ESSH1.${shareIndex}.${sb.toString('hex')}`;
    return {
      shareIndex,
      custodianRole: labels[idx] || `custodian_${shareIndex}`,
      shareToken: token,
      shareFingerprint: sha256Hex(token).slice(0, 16),
    };
  });
}

function combineSecretShamir(shareTokens) {
  if (!Array.isArray(shareTokens) || shareTokens.length < 2) {
    const err = new Error('At least 2 distinct Shamir custodian shares are required');
    err.statusCode = 400;
    err.code = 'INSUFFICIENT_CUSTODIAN_SHARES';
    throw err;
  }
  const parsed = [];
  const seenX = new Set();
  let byteLen = null;
  for (const raw of shareTokens) {
    const parts = String(raw || '').trim().split('.');
    if (parts.length !== 3 || parts[0] !== 'ESSH1') {
      const err = new Error('Invalid Shamir custodian share format');
      err.statusCode = 400;
      err.code = 'INVALID_CUSTODIAN_SHARE';
      throw err;
    }
    const x = Number(parts[1]);
    if (!Number.isInteger(x) || x < 1 || x > 255 || seenX.has(x)) {
      const err = new Error('Duplicate or invalid custodian share index');
      err.statusCode = 400;
      err.code = 'DUPLICATE_CUSTODIAN_SHARE';
      throw err;
    }
    seenX.add(x);
    const data = Buffer.from(parts[2], 'hex');
    if (byteLen === null) byteLen = data.length;
    if (data.length !== byteLen || data.length === 0) {
      const err = new Error('Mismatched Shamir share byte length');
      err.statusCode = 400;
      err.code = 'MISMATCHED_SHARE_LENGTH';
      throw err;
    }
    parsed.push({ x, data });
  }

  const out = Buffer.alloc(byteLen);
  for (let byteIdx = 0; byteIdx < byteLen; byteIdx += 1) {
    let secretByte = 0;
    for (let i = 0; i < parsed.length; i += 1) {
      let num = 1;
      let den = 1;
      for (let j = 0; j < parsed.length; j += 1) {
        if (i === j) continue;
        num = gfMul(num, parsed[j].x);
        den = gfMul(den, parsed[i].x ^ parsed[j].x);
      }
      const basis = gfDiv(num, den);
      secretByte ^= gfMul(parsed[i].data[byteIdx], basis);
    }
    out[byteIdx] = secretByte;
  }
  return out;
}

// --- AES-256-GCM AAD Envelope Vault ---
function buildAad({ artifactId, agreementId, depositId, kind }) {
  return Buffer.from(
    `escrowforge-vault-v1|${artifactId}|${agreementId || 'workspace'}|${depositId || 'general'}|${kind || 'deposit_bundle'}`,
    'utf8'
  );
}

function encryptRaw(plaintextBuf, keyBuf, aadBuf) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv);
  cipher.setAAD(aadBuf);
  const ciphertext = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
}

function decryptRaw(enc, keyBuf, aadBuf) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, Buffer.from(enc.iv, 'base64'));
  decipher.setAAD(aadBuf);
  decipher.setAuthTag(Buffer.from(enc.authTag, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(enc.ciphertext, 'base64')), decipher.final()]);
}

function storeVaultArtifact(store, {
  title,
  kind = 'deposit_bundle',
  agreementId = 'workspace',
  depositId = null,
  contentType = 'application/json',
  content,
  splitCustody = false,
  threshold = 2,
  totalShares = 3,
  actor = 'system',
}) {
  const artifactId = randomId('vlt', 6);
  const plaintextBuf = Buffer.isBuffer(content) ? content : Buffer.from(String(content ?? ''), 'utf8');
  const sha256 = sha256Hex(plaintextBuf);
  const kekVersion = store.state.vaultKeys.activeVersion;
  const kekBuf = Buffer.from(store.state.vaultKeys.keys[kekVersion], 'hex');
  const aad = buildAad({ artifactId, agreementId, depositId, kind });

  let encrypted;
  let splitMeta = {
    enabled: false,
    threshold: 0,
    totalShares: 0,
    dekFingerprint: null,
    shareMetadata: [],
  };
  let oneTimeShares = null;

  if (splitCustody) {
    // True Split-Custody: payload encrypted with random 256-bit DEK; DEK is split via GF(256) Shamir k-of-n
    // AND ALSO wrapped with KEK only for KEK rotation/verification metadata OR strictly split-custody.
    // We combine KEK + DEK via HKDF so BOTH vault KEK and 2-of-3 custodian shares are required for split release,
    // while keeping an optional escrow-verified recovery envelope when requested.
    const dek = crypto.randomBytes(32);
    const derivedKey = Buffer.from(crypto.hkdfSync('sha256', dek, kekBuf, aad, 32));
    encrypted = encryptRaw(plaintextBuf, derivedKey, aad);
    const shares = splitSecretShamir(dek, threshold, totalShares);
    oneTimeShares = shares;
    splitMeta = {
      enabled: true,
      threshold,
      totalShares,
      dekFingerprint: sha256Hex(dek).slice(0, 16),
      shareMetadata: shares.map((s) => ({
        shareIndex: s.shareIndex,
        custodianRole: s.custodianRole,
        shareFingerprint: s.shareFingerprint,
      })),
    };
  } else {
    encrypted = encryptRaw(plaintextBuf, kekBuf, aad);
  }

  const record = {
    id: artifactId,
    title: String(title || `Escrow Artifact ${artifactId}`),
    kind: String(kind),
    agreementId: String(agreementId || 'workspace'),
    depositId: depositId ? String(depositId) : null,
    contentType: String(contentType),
    sizeBytes: plaintextBuf.length,
    plaintextSha256: sha256,
    kekVersion,
    iv: encrypted.iv,
    authTag: encrypted.authTag,
    ciphertext: encrypted.ciphertext,
    splitCustody: splitMeta,
    shredded: false,
    shreddedAt: null,
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
    decryptCount: 0,
  };

  store.state.vaultArtifacts.push(record);
  store.appendAudit({
    action: 'vault.artifact_stored',
    actor,
    resourceType: 'vault_artifact',
    resourceId: artifactId,
    details: {
      kind: record.kind,
      agreementId: record.agreementId,
      depositId: record.depositId,
      sizeBytes: record.sizeBytes,
      kekVersion,
      splitCustody: splitMeta.enabled,
    },
  });
  store.save();
  return {
    artifact: summarizeArtifact(record),
    custodianShares: oneTimeShares,
  };
}

function summarizeArtifact(a) {
  return {
    id: a.id,
    title: a.title,
    kind: a.kind,
    agreementId: a.agreementId,
    depositId: a.depositId,
    contentType: a.contentType,
    sizeBytes: a.sizeBytes,
    plaintextSha256: a.plaintextSha256,
    kekVersion: a.kekVersion,
    splitCustody: a.splitCustody || { enabled: false, threshold: 0, totalShares: 0, shareMetadata: [] },
    shredded: Boolean(a.shredded),
    shreddedAt: a.shreddedAt,
    createdAt: a.createdAt,
    createdBy: a.createdBy,
    decryptCount: a.decryptCount || 0,
  };
}

function decryptVaultArtifact(store, artifactId, {
  reason,
  custodianShares = null,
  actor = 'system',
  asBuffer = false,
} = {}) {
  const cleanReason = String(reason || '').trim();
  if (cleanReason.length < 5) {
    const err = new Error('Decrypt reason (>= 5 characters) is mandatory for escrow custody audit');
    err.statusCode = 400;
    err.code = 'DECRYPT_REASON_REQUIRED';
    throw err;
  }
  const record = store.state.vaultArtifacts.find((a) => a.id === artifactId);
  if (!record) {
    const err = new Error('Vault artifact not found');
    err.statusCode = 404;
    err.code = 'ARTIFACT_NOT_FOUND';
    throw err;
  }
  if (record.shredded) {
    const err = new Error('Vault artifact has been cryptographically shredded');
    err.statusCode = 410;
    err.code = 'ARTIFACT_SHREDDED';
    throw err;
  }
  const kekHex = store.state.vaultKeys.keys[record.kekVersion];
  if (!kekHex) {
    const err = new Error('KEK version unavailable');
    err.statusCode = 500;
    err.code = 'KEK_MISSING';
    throw err;
  }
  const kekBuf = Buffer.from(kekHex, 'hex');
  const aad = buildAad({
    artifactId: record.id,
    agreementId: record.agreementId,
    depositId: record.depositId,
    kind: record.kind,
  });

  let decryptKey = kekBuf;
  if (record.splitCustody && record.splitCustody.enabled) {
    if (!Array.isArray(custodianShares) || custodianShares.length < record.splitCustody.threshold) {
      const err = new Error(`Split-custody artifact requires at least ${record.splitCustody.threshold} custodian shares`);
      err.statusCode = 409;
      err.code = 'SPLIT_CUSTODY_SHARES_REQUIRED';
      throw err;
    }
    const reconstructedDek = combineSecretShamir(custodianShares.slice(0, record.splitCustody.threshold));
    const fp = sha256Hex(reconstructedDek).slice(0, 16);
    if (!safeTimingEqual(fp, record.splitCustody.dekFingerprint)) {
      const err = new Error('Reconstructed Shamir custodian DEK fingerprint mismatch');
      err.statusCode = 403;
      err.code = 'INVALID_CUSTODIAN_SHARES';
      throw err;
    }
    decryptKey = Buffer.from(crypto.hkdfSync('sha256', reconstructedDek, kekBuf, aad, 32));
  }

  let plainBuf;
  try {
    plainBuf = decryptRaw(
      { iv: record.iv, authTag: record.authTag, ciphertext: record.ciphertext },
      decryptKey,
      aad
    );
  } catch (_) {
    const err = new Error('AES-256-GCM AAD authentication failed — ciphertext or metadata was tampered');
    err.statusCode = 422;
    err.code = 'VAULT_TAMPER_DETECTED';
    throw err;
  }

  record.decryptCount = (record.decryptCount || 0) + 1;
  store.appendAudit({
    action: 'vault.artifact_decrypted',
    actor,
    resourceType: 'vault_artifact',
    resourceId: record.id,
    details: {
      reason: cleanReason,
      agreementId: record.agreementId,
      splitCustody: Boolean(record.splitCustody && record.splitCustody.enabled),
      decryptCount: record.decryptCount,
    },
  });
  store.save();

  return {
    artifact: summarizeArtifact(record),
    contentBuffer: plainBuf,
    content: asBuffer ? plainBuf : plainBuf.toString('utf8'),
  };
}

function rotateVaultKey(store, actor = 'system') {
  const prevVersion = store.state.vaultKeys.activeVersion;
  const currentNum = Number(String(prevVersion).replace(/^kek-v/, '')) || 1;
  const nextVersion = `kek-v${currentNum + 1}`;
  const nextKekHex = crypto.randomBytes(32).toString('hex');
  const nextKekBuf = Buffer.from(nextKekHex, 'hex');
  store.state.vaultKeys.keys[nextVersion] = nextKekHex;

  let rewrapped = 0;
  let splitCustodyRetained = 0;
  for (const record of store.state.vaultArtifacts) {
    if (record.shredded) continue;
    if (record.splitCustody && record.splitCustody.enabled) {
      // Split-custody artifacts intentionally stay pinned to their sealed KEK version until custodian quorum unlocks them
      splitCustodyRetained += 1;
      continue;
    }
    const oldKekHex = store.state.vaultKeys.keys[record.kekVersion];
    if (!oldKekHex) continue;
    const aad = buildAad({
      artifactId: record.id,
      agreementId: record.agreementId,
      depositId: record.depositId,
      kind: record.kind,
    });
    const plainBuf = decryptRaw(
      { iv: record.iv, authTag: record.authTag, ciphertext: record.ciphertext },
      Buffer.from(oldKekHex, 'hex'),
      aad
    );
    const reEncrypted = encryptRaw(plainBuf, nextKekBuf, aad);
    record.iv = reEncrypted.iv;
    record.authTag = reEncrypted.authTag;
    record.ciphertext = reEncrypted.ciphertext;
    record.kekVersion = nextVersion;
    rewrapped += 1;
  }

  store.state.vaultKeys.activeVersion = nextVersion;
  store.appendAudit({
    action: 'vault.kek_rotated',
    actor,
    resourceType: 'vault',
    resourceId: nextVersion,
    details: {
      previousVersion: prevVersion,
      activeVersion: nextVersion,
      rewrappedCount: rewrapped,
      splitCustodyRetained,
    },
  });
  store.save();
  return {
    previousVersion: prevVersion,
    activeVersion: nextVersion,
    rewrappedCount: rewrapped,
    splitCustodyRetained,
  };
}

function shredVaultArtifact(store, artifactId, { reason = 'Contractual retention expiry', actor = 'system' } = {}) {
  const record = store.state.vaultArtifacts.find((a) => a.id === artifactId);
  if (!record) {
    const err = new Error('Vault artifact not found');
    err.statusCode = 404;
    err.code = 'ARTIFACT_NOT_FOUND';
    throw err;
  }
  const agreement = store.state.agreements.find((ag) => ag.id === record.agreementId);
  if (agreement && agreement.legalHold) {
    const err = new Error('Cannot shred escrow artifact while Agreement Legal Hold is active');
    err.statusCode = 409;
    err.code = 'LEGAL_HOLD_ACTIVE';
    throw err;
  }
  const activeRelease = store.state.releaseRequests.find(
    (r) => r.agreementId === record.agreementId && ['PENDING_NOTICE', 'DISPUTED', 'ARBITRATION_GRANTED'].includes(r.status)
  );
  if (activeRelease) {
    const err = new Error(`Cannot shred escrow artifact during active release request ${activeRelease.releaseNumber}`);
    err.statusCode = 409;
    err.code = 'ACTIVE_RELEASE_HOLD';
    throw err;
  }

  record.shredded = true;
  record.shreddedAt = new Date().toISOString();
  record.ciphertext = '';
  record.iv = '';
  record.authTag = '';
  store.appendAudit({
    action: 'vault.artifact_shredded',
    actor,
    resourceType: 'vault_artifact',
    resourceId: record.id,
    details: { reason: String(reason), agreementId: record.agreementId },
  });
  store.save();
  return summarizeArtifact(record);
}

module.exports = {
  splitSecretShamir,
  combineSecretShamir,
  storeVaultArtifact,
  summarizeArtifact,
  decryptVaultArtifact,
  rotateVaultKey,
  shredVaultArtifact,
};
