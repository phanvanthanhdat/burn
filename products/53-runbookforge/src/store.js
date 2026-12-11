'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const {
  randomId,
  sha256Hex,
  timingSafeEqualStr,
  sanitizeObject,
  canonicalJson,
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
  workspaceName = 'VanguardPay Core Platform — Incident Runbook & Break-Glass Control'
) {
  const now = new Date().toISOString();
  const signingKey = generateEd25519KeyPair();
  const vaultKeyId = randomId('rfvk_', 8);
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
      slug: 'vanguardpay-sre',
      name: workspaceName,
      organizationName: 'VanguardPay Financial Infrastructure Inc.',
      complianceFrameworks: ['SOC2_CC7_4', 'EU_DORA_ART_11', 'ISO27001_A5_24', 'PCI_DSS_4_0_12_10'],
      defaultReviewCadenceDays: 90,
      expiringWarningDays: 14,
      defaultApprovalTtlMinutes: 30,
      requireDualControlForProdCritical: true,
      globalExecutionFreeze: false,
      globalExecutionFreezeReason: null,
      globalExecutionFreezeUpdatedAt: null,
      portalSigningSecret: crypto.randomBytes(32).toString('hex'),
      createdAt: now,
    },
    apiKeys: [],
    revokedJtis: [],
    services: [],
    runbooks: [],
    executions: [],
    approvals: [],
    drills: [],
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

class RunbookForgeStore {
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
    if (!this.dataFile) return;
    const dir = path.dirname(this.dataFile);
    fs.mkdirSync(dir, { recursive: true });
    const tmpFile = `${this.dataFile}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmpFile, this.dataFile);
  }

  getActiveSigningKey() {
    const keys = this.state.signingKeys?.keys || [];
    const active = keys.find((k) => k.kid === this.state.signingKeys.activeKid);
    return active || keys[keys.length - 1];
  }

  getJwks() {
    return buildJwks(this.state.signingKeys);
  }

  rotateSigningKey(actor = 'system') {
    const nextKey = generateEd25519KeyPair();
    for (const k of this.state.signingKeys.keys) {
      k.active = false;
    }
    this.state.signingKeys.keys.push(nextKey);
    if (this.state.signingKeys.keys.length > 4) {
      this.state.signingKeys.keys = this.state.signingKeys.keys.slice(-4);
    }
    this.state.signingKeys.activeKid = nextKey.kid;
    this.appendAudit('signing_key.rotated', actor, {
      newKid: nextKey.kid,
      retainedKeys: this.state.signingKeys.keys.length,
    });
    this.save();
    return {
      activeKid: nextKey.kid,
      jwks: this.getJwks(),
    };
  }

  getActiveVaultKey() {
    const id = this.state.vaultKeys.activeKeyId;
    return this.state.vaultKeys.keys[id];
  }

  createApiKey({
    name,
    role = 'observer',
    allowedEnvironments = null,
    allowedServices = null,
    createdBy = 'system',
  }) {
    const generated = generateApiKey(role);
    const record = {
      id: randomId('key_', 8),
      name: String(name || `${role}-key`).trim(),
      role: generated.role,
      prefix: generated.prefix,
      keyHash: generated.keyHash,
      allowedEnvironments: Array.isArray(allowedEnvironments) && allowedEnvironments.length > 0
        ? allowedEnvironments.map((e) => String(e).toLowerCase())
        : null,
      allowedServices: Array.isArray(allowedServices) && allowedServices.length > 0
        ? allowedServices.map((s) => String(s).toLowerCase())
        : null,
      active: true,
      createdBy: normalizeActor(createdBy),
      createdAt: new Date().toISOString(),
      revokedAt: null,
    };
    this.state.apiKeys.push(record);
    this.appendAudit('api_key.created', createdBy, {
      keyId: record.id,
      role: record.role,
      prefix: record.prefix,
      allowedEnvironments: record.allowedEnvironments,
      allowedServices: record.allowedServices,
    });
    this.save();
    return {
      ...record,
      token: generated.token,
    };
  }

  revokeApiKey(keyId, actor = 'system') {
    const rec = this.state.apiKeys.find((k) => k.id === keyId);
    if (!rec) return null;
    rec.active = false;
    rec.revokedAt = new Date().toISOString();
    this.appendAudit('api_key.revoked', actor, { keyId: rec.id, prefix: rec.prefix });
    this.save();
    return rec;
  }

  authenticateApiKey(rawToken) {
    if (typeof rawToken !== 'string' || !rawToken.trim()) return null;
    const candidateHash = sha256Hex(rawToken.trim());
    for (const rec of this.state.apiKeys) {
      if (!rec.active) continue;
      if (timingSafeEqualStr(rec.keyHash, candidateHash)) {
        return {
          id: rec.id,
          name: rec.name,
          role: rec.role,
          prefix: rec.prefix,
          allowedEnvironments: rec.allowedEnvironments,
          allowedServices: rec.allowedServices,
        };
      }
    }
    return null;
  }

  revokeJti(jti, actor = 'system', reason = 'manual_revocation') {
    if (!jti) return false;
    if (!this.state.revokedJtis.includes(jti)) {
      this.state.revokedJtis.push(jti);
      this.appendAudit('portal_token.revoked', actor, { jti, reason });
      this.save();
    }
    return true;
  }

  appendAudit(action, actor, details = {}) {
    const log = this.state.auditLog;
    const prevHash = log.length > 0 ? log[log.length - 1].hash : '0'.repeat(64);
    const entryBase = {
      seq: log.length + 1,
      id: randomId('aud_', 8),
      timestamp: new Date().toISOString(),
      action: String(action),
      actor: normalizeActor(actor),
      details: sanitizeObject(details),
      prevHash,
    };
    const hash = sha256Hex(canonicalJson(entryBase));
    const entry = { ...entryBase, hash };
    log.push(entry);
    return entry;
  }

  verifyAuditChain() {
    const log = this.state.auditLog || [];
    let expectedPrev = '0'.repeat(64);
    for (let i = 0; i < log.length; i += 1) {
      const entry = log[i];
      if (entry.seq !== i + 1) {
        return { valid: false, brokenAt: i, reason: 'SEQUENCE_MISMATCH', total: log.length };
      }
      if (!timingSafeEqualStr(String(entry.prevHash || ''), expectedPrev)) {
        return { valid: false, brokenAt: i, reason: 'PREV_HASH_MISMATCH', total: log.length };
      }
      const { hash, ...rest } = entry;
      const recomputed = sha256Hex(canonicalJson(rest));
      if (!timingSafeEqualStr(String(hash || ''), recomputed)) {
        return { valid: false, brokenAt: i, reason: 'ENTRY_HASH_TAMPERED', total: log.length };
      }
      expectedPrev = hash;
    }
    return {
      valid: true,
      total: log.length,
      headHash: log.length > 0 ? log[log.length - 1].hash : '0'.repeat(64),
    };
  }
}

module.exports = {
  RunbookForgeStore,
  createInitialState,
  normalizeActor,
};
