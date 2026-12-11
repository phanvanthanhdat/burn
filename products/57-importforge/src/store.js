'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const {
  randomId,
  sha256Hex,
  canonicalJson,
  sanitizeObject,
  generateEd25519KeyPair,
} = require('./security');

function createEmptyState() {
  const initialKey = generateEd25519KeyPair();
  const initialKekId = randomId('kek', 6);
  const initialKekHex = crypto.randomBytes(32).toString('hex');
  return {
    schemaVersion: 1,
    workspace: {
      name: 'ImportForge Customer Data Onboarding Workspace',
      slug: 'importforge-prod',
      frozen: false,
      freezeReason: null,
      frozenAt: null,
      frozenBy: null,
      defaultMaxErrorRatePct: 10,
      defaultGovernanceRowThreshold: 500,
      stagingRetentionHours: 72,
      createdAt: new Date().toISOString(),
    },
    signingKeys: {
      activeKid: initialKey.kid,
      keys: [initialKey],
    },
    vault: {
      activeKekId: initialKekId,
      keks: {
        [initialKekId]: initialKekHex,
      },
      artifacts: [],
    },
    portalSecret: crypto.randomBytes(32).toString('hex'),
    revokedJtis: [],
    portalShares: [],
    apiKeys: [],
    webhooks: [],
    webhookDeliveries: [],
    blueprints: [],
    sessions: [],
    commits: [],
    rollbacks: [],
    waivers: [],
    certificates: [],
    radarAlerts: [],
    auditLog: [],
  };
}

class ImportForgeStore {
  constructor(options = {}) {
    this.filePath = options.filePath || null;
    this.state = createEmptyState();
    this.loadedFromDisk = false;
    if (this.filePath && fs.existsSync(this.filePath)) {
      this.load();
    }
  }

  load() {
    if (!this.filePath || !fs.existsSync(this.filePath)) return false;
    const raw = fs.readFileSync(this.filePath, 'utf8');
    const parsed = sanitizeObject(JSON.parse(raw));
    const defaults = createEmptyState();
    this.state = {
      ...defaults,
      ...parsed,
      workspace: { ...defaults.workspace, ...(parsed.workspace || {}) },
      signingKeys: parsed.signingKeys?.keys?.length ? parsed.signingKeys : defaults.signingKeys,
      vault: parsed.vault?.activeKekId ? parsed.vault : defaults.vault,
    };
    this.loadedFromDisk = true;
    return true;
  }

  save() {
    if (!this.filePath) return;
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmp, this.filePath);
  }

  getActiveSigningKey() {
    const keys = this.state.signingKeys?.keys || [];
    const active = keys.find((k) => k.kid === this.state.signingKeys.activeKid);
    if (active) return active;
    if (keys.length > 0) return keys[keys.length - 1];
    const fresh = generateEd25519KeyPair();
    this.state.signingKeys = { activeKid: fresh.kid, keys: [fresh] };
    this.save();
    return fresh;
  }

  rotateSigningKey(actor = 'system') {
    const nextKey = generateEd25519KeyPair();
    for (const k of this.state.signingKeys.keys) {
      k.active = false;
    }
    this.state.signingKeys.keys.push(nextKey);
    if (this.state.signingKeys.keys.length > 5) {
      this.state.signingKeys.keys = this.state.signingKeys.keys.slice(-5);
    }
    this.state.signingKeys.activeKid = nextKey.kid;
    this.appendAudit({
      action: 'signing_key.rotated',
      actor,
      resourceType: 'signing_key',
      resourceId: nextKey.kid,
      details: { totalKeys: this.state.signingKeys.keys.length },
    });
    this.save();
    return nextKey;
  }

  appendAudit({ action, actor = 'system', resourceType = 'workspace', resourceId = null, details = {} }) {
    const log = this.state.auditLog;
    const seq = log.length + 1;
    const prevHash = log.length > 0 ? log[log.length - 1].entryHash : 'GENESIS';
    const actorStr = typeof actor === 'string' ? actor : (actor?.label || actor?.id || 'system');
    const body = sanitizeObject({
      id: randomId('aud', 8),
      seq,
      timestamp: new Date().toISOString(),
      action,
      actor: actorStr,
      resourceType,
      resourceId,
      details,
      prevHash,
    });
    const entryHash = sha256Hex(canonicalJson(body));
    const entry = { ...body, entryHash };
    log.push(entry);
    this.save();
    return entry;
  }

  verifyAuditChain() {
    const log = this.state.auditLog || [];
    let expectedPrev = 'GENESIS';
    for (let i = 0; i < log.length; i += 1) {
      const entry = log[i];
      if (entry.seq !== i + 1) {
        return { valid: false, totalEntries: log.length, brokenAtSeq: i + 1, reason: 'SEQUENCE_MISMATCH' };
      }
      if (entry.prevHash !== expectedPrev) {
        return { valid: false, totalEntries: log.length, brokenAtSeq: entry.seq, reason: 'PREV_HASH_MISMATCH' };
      }
      const { entryHash, ...body } = entry;
      const computed = sha256Hex(canonicalJson(body));
      if (computed !== entryHash) {
        return { valid: false, totalEntries: log.length, brokenAtSeq: entry.seq, reason: 'ENTRY_HASH_TAMPERED' };
      }
      expectedPrev = entryHash;
    }
    return {
      valid: true,
      totalEntries: log.length,
      headHash: log.length > 0 ? log[log.length - 1].entryHash : 'GENESIS',
    };
  }
}

module.exports = {
  ImportForgeStore,
  createEmptyState,
};
