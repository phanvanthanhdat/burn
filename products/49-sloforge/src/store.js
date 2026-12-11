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

function createInitialState(workspaceName = 'Apex Cloud SRE — Error Budget & SLA Reliability Hub') {
  const signingKey = generateEd25519KeyPair();
  const initialVaultKeyId = `slvk_${crypto.randomBytes(4).toString('hex')}`;
  const initialVaultKeyHex = crypto.randomBytes(32).toString('hex');

  return {
    schemaVersion: 1,
    workspace: {
      id: randomId('ws'),
      name: workspaceName,
      defaultFreezeThresholdPercent: 0,
      defaultWarningThresholdPercent: 20,
      blockReleaseOnCriticalBurn: true,
      blockReleaseOnHighBurn: true,
      allowReliabilityFixDuringFreeze: true,
      slaNearBreachHeadroomPercent: 25,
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
    services: [],
    slos: [],
    sliSamples: [],
    maintenanceWindows: [],
    burnAlerts: [],
    waivers: [],
    gateEvaluations: [],
    slaContracts: [],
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

class SLOStore {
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

  createApiKey({ name, role = 'service_engineer', allowedServiceSlugs = null, createdBy = 'system' }) {
    const gen = generateApiKey(role);
    const record = {
      id: randomId('key'),
      name: String(name || `${role} key`).slice(0, 80),
      role: gen.role,
      prefix: gen.prefix,
      hash: gen.hash,
      allowedServiceSlugs:
        Array.isArray(allowedServiceSlugs) && allowedServiceSlugs.length > 0
          ? allowedServiceSlugs.map((s) => String(s).trim().toLowerCase()).filter(Boolean)
          : null,
      revoked: false,
      createdBy,
      createdAt: new Date().toISOString()
    };
    this.state.apiKeys.push(record);
    this.appendAudit({
      action: 'api_key.created',
      actor: createdBy,
      resourceType: 'api_key',
      resourceId: record.id,
      details: { name: record.name, role: record.role, allowedServiceSlugs: record.allowedServiceSlugs }
    });
    this.save();
    return { record, rawKey: gen.raw };
  }

  authenticateApiKey(rawKey) {
    if (!rawKey || typeof rawKey !== 'string') return null;
    const hash = sha256Hex(rawKey.trim());
    const match = this.state.apiKeys.find((k) => !k.revoked && k.hash === hash);
    return match || null;
  }

  revokeApiKey(keyId, actorEmail = 'system') {
    const record = this.state.apiKeys.find((k) => k.id === keyId);
    if (!record) return null;
    record.revoked = true;
    record.revokedAt = new Date().toISOString();
    this.appendAudit({
      action: 'api_key.revoked',
      actor: actorEmail,
      resourceType: 'api_key',
      resourceId: keyId,
      details: { role: record.role }
    });
    this.save();
    return record;
  }

  revokeJti(jti, actorEmail = 'system', reason = 'manual_revocation') {
    if (!jti) return false;
    if (!this.state.revokedJtis.includes(jti)) {
      this.state.revokedJtis.push(jti);
    }
    this.appendAudit({
      action: 'portal_token.revoked',
      actor: actorEmail,
      resourceType: 'portal_token',
      resourceId: jti,
      details: { reason }
    });
    this.save();
    return true;
  }

  recordCertificate(certObj, meta = {}) {
    const entry = {
      certId: certObj.certId,
      certType: certObj.certType,
      kid: certObj.kid,
      issuedAt: certObj.issuedAt,
      payloadSha256: certObj.payloadSha256,
      token: certObj.token,
      payload: certObj.payload,
      meta
    };
    this.state.certificates.push(entry);
    this.save();
    return entry;
  }

  appendAudit({ action, actor = 'system', resourceType = 'workspace', resourceId = null, details = {} }) {
    const prev = this.state.auditLog[this.state.auditLog.length - 1];
    const seq = prev ? prev.seq + 1 : 1;
    const prevHash = prev ? prev.hash : '0'.repeat(64);
    const timestamp = new Date().toISOString();
    const base = {
      seq,
      timestamp,
      action,
      actor,
      resourceType,
      resourceId,
      details,
      prevHash
    };
    const hash = sha256Hex(canonicalJson(base));
    const entry = { ...base, hash };
    this.state.auditLog.push(entry);
    return entry;
  }

  verifyAuditChain() {
    const log = this.state.auditLog || [];
    let expectedPrev = '0'.repeat(64);
    for (let i = 0; i < log.length; i += 1) {
      const item = log[i];
      if (item.seq !== i + 1) {
        return { valid: false, total: log.length, brokenAtSeq: item.seq, reason: 'SEQUENCE_GAP' };
      }
      if (item.prevHash !== expectedPrev) {
        return { valid: false, total: log.length, brokenAtSeq: item.seq, reason: 'PREV_HASH_MISMATCH' };
      }
      const { hash, ...rest } = item;
      const recomputed = sha256Hex(canonicalJson(rest));
      if (hash !== recomputed) {
        return { valid: false, total: log.length, brokenAtSeq: item.seq, reason: 'HASH_TAMPERED' };
      }
      expectedPrev = hash;
    }
    return {
      valid: true,
      total: log.length,
      headHash: log.length > 0 ? log[log.length - 1].hash : '0'.repeat(64)
    };
  }
}

module.exports = {
  createInitialState,
  SLOStore
};
