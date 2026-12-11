'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {
  randomId,
  sha256Hex,
  canonicalJson,
  generateEd25519KeyPair,
  generateApiKey
} = require('./security');

function createInitialState(workspaceName = 'Acme Cloud Email Security & Agency Ops') {
  const signingKey = generateEd25519KeyPair();
  const initialVaultKeyId = `dmvk_${crypto.randomBytes(4).toString('hex')}`;
  const initialVaultKeyHex = crypto.randomBytes(32).toString('hex');

  return {
    schemaVersion: 1,
    workspace: {
      id: randomId('ws'),
      name: workspaceName,
      minEnforcementPassRatePct: 95,
      dkimMaxAgeDays: 180,
      minDkimKeyBits: 2048,
      spoofingAlertThresholdPct: 5,
      portalSigningSecret: crypto.randomBytes(32).toString('hex'),
      createdAt: new Date().toISOString()
    },
    signingKeys: {
      activeKid: signingKey.kid,
      keys: [signingKey]
    },
    vaultKeys: {
      activeKeyId: initialVaultKeyId,
      keys: {
        [initialVaultKeyId]: {
          keyId: initialVaultKeyId,
          keyHex: initialVaultKeyHex,
          createdAt: new Date().toISOString(),
          active: true
        }
      }
    },
    apiKeys: [],
    revokedJtis: [],
    dnsDirectory: {}, // Deterministic DNS TXT/A/MX cache for offline SPF recursion & simulation
    domains: [],
    ruaReports: [],
    rufSamples: [],
    dkimKeys: [],
    dkimRotations: [],
    vaultDocuments: [],
    portals: [],
    certificates: [],
    webhooks: [],
    webhookDeliveries: [],
    sweepState: {
      lastSweepAt: null,
      cooldowns: {}
    },
    auditLog: []
  };
}

class DmarcStore {
  constructor(dataFile = null) {
    this.dataFile = dataFile;
    this.state = null;
    this._loadOrInit();
  }

  _loadOrInit() {
    if (this.dataFile && fs.existsSync(this.dataFile)) {
      try {
        const raw = fs.readFileSync(this.dataFile, 'utf8');
        this.state = JSON.parse(raw);
        return;
      } catch {
        // Re-initialize cleanly if file is empty or corrupt during bootstrap
      }
    }
    this.state = createInitialState();
    this.save();
  }

  save() {
    if (!this.dataFile) return;
    const dir = path.dirname(this.dataFile);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    const tmpFile = `${this.dataFile}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmpFile, this.dataFile);
  }

  getActiveSigningKey() {
    const active = this.state.signingKeys.keys.find((k) => k.kid === this.state.signingKeys.activeKid);
    return active || this.state.signingKeys.keys[0];
  }

  rotateSigningKey(actorEmail = 'system') {
    const nextKey = generateEd25519KeyPair();
    const currentActive = this.getActiveSigningKey();
    const retained = currentActive ? [nextKey, currentActive] : [nextKey];
    this.state.signingKeys = {
      activeKid: nextKey.kid,
      keys: retained
    };
    this.appendAudit({
      action: 'signing_key.rotated',
      actor: actorEmail,
      resourceType: 'jwks',
      resourceId: nextKey.kid,
      details: { previousKid: currentActive ? currentActive.kid : null, activeKid: nextKey.kid }
    });
    this.save();
    return nextKey;
  }

  registerApiKey({ label, role = 'deliverability_lead', createdBy = 'system', rawKeyOverride = null }) {
    let keyObj;
    if (rawKeyOverride) {
      keyObj = {
        raw: rawKeyOverride,
        prefix: rawKeyOverride.slice(0, 15),
        hash: sha256Hex(rawKeyOverride),
        role
      };
    } else {
      keyObj = generateApiKey(role);
    }
    const record = {
      id: randomId('key'),
      label: label || `${role} key`,
      role: keyObj.role,
      prefix: keyObj.prefix,
      hash: keyObj.hash,
      active: true,
      createdBy,
      createdAt: new Date().toISOString()
    };
    this.state.apiKeys.push(record);
    this.save();
    return { record, rawKey: keyObj.raw };
  }

  authenticateApiKey(rawKey) {
    if (!rawKey || typeof rawKey !== 'string') return null;
    const h = sha256Hex(rawKey.trim());
    const found = this.state.apiKeys.find((k) => k.active && k.hash === h);
    return found || null;
  }

  appendAudit({ action, actor = 'system', role = 'system', resourceType = 'workspace', resourceId = null, details = {} }) {
    const prev = this.state.auditLog.length > 0 ? this.state.auditLog[this.state.auditLog.length - 1] : null;
    const prevHash = prev ? prev.hash : 'GENESIS_DMARCFORGE_V1';
    const seq = this.state.auditLog.length + 1;
    const timestamp = new Date().toISOString();
    const body = {
      seq,
      timestamp,
      action,
      actor,
      role,
      resourceType,
      resourceId,
      details,
      prevHash
    };
    const hash = sha256Hex(canonicalJson(body));
    const entry = {
      id: randomId('aud'),
      ...body,
      hash
    };
    this.state.auditLog.push(entry);
    this.save();
    return entry;
  }

  verifyAuditChain() {
    let expectedPrev = 'GENESIS_DMARCFORGE_V1';
    for (let i = 0; i < this.state.auditLog.length; i += 1) {
      const entry = this.state.auditLog[i];
      if (entry.seq !== i + 1) {
        return { valid: false, brokenAtSeq: entry.seq, reason: `Sequence mismatch at index ${i}` };
      }
      if (entry.prevHash !== expectedPrev) {
        return { valid: false, brokenAtSeq: entry.seq, reason: `prevHash mismatch at seq ${entry.seq}` };
      }
      const recomputed = sha256Hex(canonicalJson({
        seq: entry.seq,
        timestamp: entry.timestamp,
        action: entry.action,
        actor: entry.actor,
        role: entry.role,
        resourceType: entry.resourceType,
        resourceId: entry.resourceId,
        details: entry.details,
        prevHash: entry.prevHash
      }));
      if (recomputed !== entry.hash) {
        return { valid: false, brokenAtSeq: entry.seq, reason: `Hash tamper detected at seq ${entry.seq}` };
      }
      expectedPrev = entry.hash;
    }
    return {
      valid: true,
      length: this.state.auditLog.length,
      headHash: this.state.auditLog.length ? this.state.auditLog[this.state.auditLog.length - 1].hash : expectedPrev
    };
  }
}

module.exports = {
  createInitialState,
  DmarcStore
};
