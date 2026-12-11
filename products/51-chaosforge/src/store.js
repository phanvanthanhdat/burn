'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const {
  ROLE_TO_PREFIX,
  randomId,
  sha256Hex,
  timingSafeEqualStr,
  sanitizeObject,
  canonicalJson,
  normalizeSlug,
  generateApiKey,
  generateEd25519KeyPair,
  buildJwks,
} = require('./security');

function normalizeActor(actor) {
  if (!actor) return 'system';
  if (typeof actor === 'string') return actor;
  if (typeof actor === 'object') {
    return String(actor.email || actor.name || actor.id || 'system');
  }
  return 'system';
}

function createInitialState(
  workspaceName = 'AegisPay Core Infrastructure — Resilience & DORA Operations'
) {
  const now = new Date().toISOString();
  const signingKey = generateEd25519KeyPair();
  const vaultKeyId = randomId('cfvk_', 8);
  const vaultKeyHex = crypto.randomBytes(32).toString('hex');

  return {
    schemaVersion: 1,
    signingKeys: {
      activeKid: signingKey.kid,
      keys: [signingKey],
    },
    vaultKeys: {
      activeKeyId: vaultKeyId,
      keys: {
        [vaultKeyId]: {
          keyId: vaultKeyId,
          keyHex: vaultKeyHex,
          createdAt: now,
          active: true,
        },
      },
    },
    workspace: {
      id: randomId('ws', 8),
      name: workspaceName,
      organizationName: 'AegisPay Financial Technologies Inc.',
      doraTier: 'significant_financial_entity',
      defaultTier0CadenceDays: 90,
      defaultTier1CadenceDays: 180,
      defaultTier2CadenceDays: 365,
      maxUnwaivedBlastRadiusPct: 25,
      requireDualControlOnProdHighRisk: true,
      globalKillSwitchActive: false,
      globalKillSwitchReason: null,
      globalKillSwitchUpdatedAt: null,
      portalSigningSecret: crypto.randomBytes(32).toString('hex'),
      createdAt: now,
    },
    apiKeys: [],
    revokedJtis: [],
    services: [],
    freezeWindows: [],
    scenarios: [],
    gameDays: [],
    actionItems: [],
    waivers: [],
    gateEvaluations: [],
    vaultDocuments: [],
    portals: [],
    certificates: [],
    webhooks: [],
    webhookDeliveries: [],
    sweepState: {
      lastSweepAt: null,
      cooldowns: {},
    },
    auditLog: [],
  };
}

class ChaosStore {
  constructor(dataFile = null, opts = {}) {
    this.dataFile = dataFile || null;
    if (this.dataFile && fs.existsSync(this.dataFile)) {
      const raw = fs.readFileSync(this.dataFile, 'utf8');
      const loaded = sanitizeObject(JSON.parse(raw));
      const base = createInitialState(opts.workspaceName);
      this.state = {
        ...base,
        ...loaded,
        workspace: { ...base.workspace, ...(loaded.workspace || {}) },
        sweepState: { ...base.sweepState, ...(loaded.sweepState || {}) },
      };
    } else {
      this.state = createInitialState(opts.workspaceName);
      if (this.dataFile) {
        this.save();
      }
    }
  }

  save() {
    if (!this.dataFile) {
      return;
    }
    const dir = path.dirname(this.dataFile);
    fs.mkdirSync(dir, { recursive: true });
    const tmpFile = `${this.dataFile}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmpFile, this.dataFile);
  }

  getActiveSigningKey() {
    const { activeKid, keys } = this.state.signingKeys;
    return keys.find((k) => k.kid === activeKid) || keys[0] || null;
  }

  rotateSigningKey(actorEmail = 'system') {
    const currentActive = this.getActiveSigningKey();
    const nextKey = generateEd25519KeyPair();
    this.state.signingKeys.activeKid = nextKey.kid;
    // Retain [nextKey, currentActive] for zero-downtime dual-key JWKS verification
    this.state.signingKeys.keys = currentActive ? [nextKey, currentActive] : [nextKey];

    this.appendAudit('SIGNING_KEY_ROTATED', normalizeActor(actorEmail), {
      previousKid: currentActive ? currentActive.kid : null,
      activeKid: nextKey.kid,
      retainedKids: this.state.signingKeys.keys.map((k) => k.kid),
    });
    this.save();

    return {
      activeKid: nextKey.kid,
      previousKid: currentActive ? currentActive.kid : null,
      key: nextKey,
      jwks: this.getJwks(),
    };
  }

  getJwks() {
    return buildJwks(this.state.signingKeys.keys);
  }

  recordCertificate(cert) {
    if (!cert || !cert.token) {
      throw new Error('Certificate with token is required');
    }
    const entry = {
      certId: cert.certId,
      typ: cert.typ,
      kid: cert.kid,
      issuedAt: cert.issuedAt || new Date().toISOString(),
      sha256: cert.sha256 || sha256Hex(cert.token),
      payload: sanitizeObject(cert.payload || {}),
      token: cert.token,
    };
    this.state.certificates.push(entry);
    this.save();
    return entry;
  }

  addApiKey({ name, role, allowedServiceSlugs = [], createdBy = 'system', email = null } = {}) {
    if (!role || !ROLE_TO_PREFIX[role]) {
      const err = new Error(`Invalid role for API key: ${role}`);
      err.status = 400;
      err.code = 'INVALID_ROLE';
      err.error = err.message;
      throw err;
    }
    const rawKey = generateApiKey(role);
    const creator = normalizeActor(createdBy);
    const record = {
      id: randomId('key', 8),
      name: String(name || `${role}-api-key`).trim(),
      role,
      email: email || `${role}@aegispay.io`,
      prefix: ROLE_TO_PREFIX[role],
      keyHash: sha256Hex(rawKey),
      keyPreview: `${rawKey.slice(0, 12)}...${rawKey.slice(-4)}`,
      allowedServiceSlugs: Array.isArray(allowedServiceSlugs)
        ? allowedServiceSlugs.map(normalizeSlug).filter(Boolean)
        : [],
      active: true,
      createdBy: creator,
      createdAt: new Date().toISOString(),
    };
    this.state.apiKeys.push(record);
    this.appendAudit('API_KEY_CREATED', creator, {
      keyId: record.id,
      name: record.name,
      role: record.role,
      allowedServiceSlugs: record.allowedServiceSlugs,
    });
    this.save();
    return { record, rawKey };
  }

  findApiKey(rawKey) {
    if (typeof rawKey !== 'string' || !rawKey.trim()) {
      return null;
    }
    const candidateHash = sha256Hex(rawKey.trim());
    let matched = null;
    for (const entry of this.state.apiKeys) {
      if (entry && entry.active !== false && timingSafeEqualStr(entry.keyHash, candidateHash)) {
        matched = entry;
      }
    }
    return matched;
  }

  revokeJti(jti, reason = 'revoked', actorEmail = 'system') {
    if (!jti || typeof jti !== 'string') {
      const err = new Error('jti is required for revocation');
      err.status = 400;
      err.code = 'INVALID_JTI';
      err.error = err.message;
      throw err;
    }
    const existing = this.state.revokedJtis.find((r) => r.jti === jti);
    if (existing) {
      return existing;
    }
    const entry = {
      jti,
      reason: String(reason || 'revoked'),
      revokedBy: normalizeActor(actorEmail),
      revokedAt: new Date().toISOString(),
    };
    this.state.revokedJtis.push(entry);
    this.appendAudit('TOKEN_JTI_REVOKED', entry.revokedBy, {
      jti: entry.jti,
      reason: entry.reason,
    });
    this.save();
    return entry;
  }

  appendAudit(action, actor, details = {}) {
    const log = this.state.auditLog;
    const seq = log.length + 1;
    const prevHash = log.length === 0 ? 'GENESIS' : log[log.length - 1].hash;
    const timestamp = new Date().toISOString();
    const actorLabel = normalizeActor(actor);
    const cleanDetails = sanitizeObject(details || {});

    const hash = sha256Hex(
      canonicalJson({
        seq,
        timestamp,
        action: String(action),
        actor: actorLabel,
        details: cleanDetails,
        prevHash,
      })
    );

    const entry = {
      seq,
      timestamp,
      action: String(action),
      actor: actorLabel,
      details: cleanDetails,
      prevHash,
      hash,
    };
    log.push(entry);
    this.save();
    return entry;
  }

  verifyAuditChain() {
    const log = this.state.auditLog;
    for (let i = 0; i < log.length; i += 1) {
      const entry = log[i];
      const expectedSeq = i + 1;
      const expectedPrev = i === 0 ? 'GENESIS' : log[i - 1].hash;

      if (entry.seq !== expectedSeq) {
        return {
          valid: false,
          total: log.length,
          brokenAt: i,
          reason: `Sequence mismatch at index ${i}: expected ${expectedSeq}, got ${entry.seq}`,
        };
      }
      if (!timingSafeEqualStr(String(entry.prevHash || ''), String(expectedPrev))) {
        return {
          valid: false,
          total: log.length,
          brokenAt: i,
          reason: `Previous hash chain link broken at index ${i}`,
        };
      }
      const recomputed = sha256Hex(
        canonicalJson({
          seq: entry.seq,
          timestamp: entry.timestamp,
          action: entry.action,
          actor: entry.actor,
          details: entry.details,
          prevHash: entry.prevHash,
        })
      );
      if (!timingSafeEqualStr(String(entry.hash || ''), recomputed)) {
        return {
          valid: false,
          total: log.length,
          brokenAt: i,
          reason: `Entry hash tampered at index ${i}`,
        };
      }
    }

    return {
      valid: true,
      total: log.length,
      brokenAt: null,
      reason: null,
    };
  }
}

module.exports = {
  createInitialState,
  ChaosStore,
};
