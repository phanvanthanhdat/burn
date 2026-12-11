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

const DEFAULT_AI_MODEL_RATES = {
  'gpt-4o': {
    provider: 'OpenAI',
    inputPer1MUsd: 2.50,
    cachedInputPer1MUsd: 1.25,
    outputPer1MUsd: 10.00,
    reasoningPer1MUsd: 10.00
  },
  'gpt-4o-mini': {
    provider: 'OpenAI',
    inputPer1MUsd: 0.15,
    cachedInputPer1MUsd: 0.075,
    outputPer1MUsd: 0.60,
    reasoningPer1MUsd: 0.60
  },
  'claude-3-7-sonnet': {
    provider: 'Anthropic',
    inputPer1MUsd: 3.00,
    cachedInputPer1MUsd: 0.30,
    outputPer1MUsd: 15.00,
    reasoningPer1MUsd: 15.00
  },
  'gemini-2.5-pro': {
    provider: 'Google Cloud',
    inputPer1MUsd: 1.25,
    cachedInputPer1MUsd: 0.3125,
    outputPer1MUsd: 10.00,
    reasoningPer1MUsd: 10.00
  },
  'gemini-2.5-flash': {
    provider: 'Google Cloud',
    inputPer1MUsd: 0.15,
    cachedInputPer1MUsd: 0.0375,
    outputPer1MUsd: 0.60,
    reasoningPer1MUsd: 3.50
  },
  'llama-3.3-70b': {
    provider: 'Together/Bedrock',
    inputPer1MUsd: 0.72,
    cachedInputPer1MUsd: 0.36,
    outputPer1MUsd: 0.72,
    reasoningPer1MUsd: 0.72
  },
  'h100-gpu-hour': {
    provider: 'GPU Cloud',
    hourlyUsd: 2.95,
    inputPer1MUsd: 0,
    cachedInputPer1MUsd: 0,
    outputPer1MUsd: 0,
    reasoningPer1MUsd: 0
  }
};

function createInitialState(workspaceName = 'NimbusAI Cloud') {
  const signingKey = generateEd25519KeyPair();
  const initialVaultKeyId = `ffvk_${crypto.randomBytes(4).toString('hex')}`;
  const initialVaultKeyHex = crypto.randomBytes(32).toString('hex');

  return {
    schemaVersion: 1,
    workspace: {
      id: randomId('ws'),
      name: workspaceName,
      currency: 'USD',
      fiscalMonth: '2026-12',
      requiredTags: ['env', 'owner', 'cost_center'],
      sharedCostCenter: 'shared-platform',
      marginHealthyPct: 70,
      marginWatchPct: 50,
      anomalyZScoreThreshold: 2.5,
      anomalyMinDeltaMicros: 50_000_000, // $50 minimum delta
      anomalyMinPctIncrease: 35,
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
    aiModelRates: JSON.parse(JSON.stringify(DEFAULT_AI_MODEL_RATES)),
    costItems: [],
    ingestedDedupKeys: {},
    allocationRules: [],
    sharedCostPolicies: [],
    tenants: [],
    budgets: [],
    anomalies: [],
    savings: [],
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

class FinOpsStore {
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
        // Re-initialize cleanly if file is empty/corrupt during bootstrap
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
    // Retain current + previous key for zero-downtime dual-key JWKS verification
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

  registerApiKey({ label, role = 'finops_lead', createdBy = 'system', rawKeyOverride = null }) {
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
    const prevHash = prev ? prev.hash : 'GENESIS_FINOPSFORGE_V1';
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
    let expectedPrev = 'GENESIS_FINOPSFORGE_V1';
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
      count: this.state.auditLog.length,
      headHash: this.state.auditLog.length ? this.state.auditLog[this.state.auditLog.length - 1].hash : expectedPrev
    };
  }
}

module.exports = {
  DEFAULT_AI_MODEL_RATES,
  createInitialState,
  FinOpsStore
};
