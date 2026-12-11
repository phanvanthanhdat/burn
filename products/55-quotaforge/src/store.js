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
  workspaceName = 'Northstar Cloud Analytics — SaaS Entitlements & Plan Matrix'
) {
  const now = new Date().toISOString();
  const signingKey = generateEd25519KeyPair();
  const vaultKeyId = randomId('qfvk_', 8);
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
      slug: 'northstar-entitlements',
      name: workspaceName,
      organizationName: 'Northstar Cloud Analytics Inc.',
      currency: 'USD',
      defaultSoftWarnPct: 80,
      defaultOverrideWarningDays: 14,
      maxOverrideDays: 365,
      globalEntitlementFreeze: false,
      globalEntitlementFreezeReason: null,
      globalEntitlementFreezeUpdatedAt: null,
      portalSigningSecret: crypto.randomBytes(32).toString('hex'),
      createdAt: now,
    },
    apiKeys: [],
    revokedJtis: [],
    features: [],
    plans: [],
    addons: [],
    customers: [],
    seatAssignments: [],
    usageMeters: {},
    usageIdempotency: {},
    usageEvents: [],
    overrides: [],
    migrations: [],
    gateEvaluations: [],
    vaultArtifacts: [],
    portals: [],
    certificates: [],
    webhooks: [],
    webhookDeliveries: [],
    sweepState: {
      lastSweepAt: null,
      cooldowns: {},
    },
    metricsCounters: {
      checksTotal: 0,
      consumesTotal: 0,
      hardBlocksTotal: 0,
      softWarnsTotal: 0,
      graceAllowsTotal: 0,
    },
    auditLog: [],
  };
}

class QuotaForgeStore {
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
        metricsCounters: { ...base.metricsCounters, ...(loaded.metricsCounters || {}) },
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
    allowedTenants = null,
    allowedFeatures = null,
    createdBy = 'system',
  }) {
    const gen = generateApiKey(role);
    const record = {
      id: randomId('key_', 8),
      name: String(name || `${role} key`).trim(),
      role,
      prefix: gen.prefix,
      keyHash: gen.keyHash,
      masked: gen.masked,
      allowedTenants: Array.isArray(allowedTenants) && allowedTenants.length > 0
        ? allowedTenants.map((t) => String(t).trim())
        : null,
      allowedFeatures: Array.isArray(allowedFeatures) && allowedFeatures.length > 0
        ? allowedFeatures.map((f) => String(f).trim())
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
      allowedTenants: record.allowedTenants,
      allowedFeatures: record.allowedFeatures,
    });
    this.save();
    return {
      key: { ...record },
      plaintext: gen.plaintext,
    };
  }

  authenticateApiKey(plaintext) {
    if (!plaintext || typeof plaintext !== 'string') return null;
    const hash = sha256Hex(plaintext);
    for (const k of this.state.apiKeys) {
      if (k.active && timingSafeEqualStr(k.keyHash, hash)) {
        return {
          id: k.id,
          name: k.name,
          role: k.role,
          allowedTenants: k.allowedTenants,
          allowedFeatures: k.allowedFeatures,
        };
      }
    }
    return null;
  }

  revokeApiKey(keyId, actor = 'system') {
    const record = this.state.apiKeys.find((k) => k.id === keyId);
    if (!record) return null;
    record.active = false;
    record.revokedAt = new Date().toISOString();
    this.appendAudit('api_key.revoked', actor, { keyId: record.id, role: record.role });
    this.save();
    return record;
  }

  storeCertificate(cert) {
    this.state.certificates.push(cert);
    if (this.state.certificates.length > 500) {
      this.state.certificates = this.state.certificates.slice(-500);
    }
    return cert;
  }

  appendAudit(action, actor, details = {}) {
    const log = this.state.auditLog;
    const prevHash = log.length > 0 ? log[log.length - 1].hash : '0'.repeat(64);
    const seq = log.length + 1;
    const entryBody = sanitizeObject({
      seq,
      timestamp: new Date().toISOString(),
      action: String(action),
      actor: normalizeActor(actor),
      details,
      prevHash,
    });
    const hash = sha256Hex(canonicalJson(entryBody));
    const entry = { ...entryBody, hash };
    log.push(entry);
    return entry;
  }

  verifyAuditChain() {
    const log = this.state.auditLog;
    let prevHash = '0'.repeat(64);
    for (let i = 0; i < log.length; i += 1) {
      const entry = log[i];
      if (entry.seq !== i + 1) {
        return { valid: false, brokenAtSeq: entry.seq, reason: 'SEQUENCE_MISMATCH' };
      }
      if (!timingSafeEqualStr(entry.prevHash || '', prevHash)) {
        return { valid: false, brokenAtSeq: entry.seq, reason: 'PREV_HASH_MISMATCH' };
      }
      const { hash, ...body } = entry;
      const expected = sha256Hex(canonicalJson(body));
      if (!timingSafeEqualStr(hash || '', expected)) {
        return { valid: false, brokenAtSeq: entry.seq, reason: 'ENTRY_HASH_TAMPERED' };
      }
      prevHash = hash;
    }
    return {
      valid: true,
      totalEntries: log.length,
      headHash: prevHash,
    };
  }
}

module.exports = {
  QuotaForgeStore,
  createInitialState,
  normalizeActor,
};
