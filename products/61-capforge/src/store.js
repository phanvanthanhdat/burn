'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const {
  randomId,
  sha256Hex,
  canonicalJson,
  generateSigningKeyPair,
  actorLabel,
} = require('./security');

class CapForgeStore {
  constructor({ filePath = null } = {}) {
    this.filePath = filePath || null;
    this.loadedFromDisk = false;
    this.state = this.createEmptyState();
    if (this.filePath) {
      this.load();
    }
  }

  createEmptyState() {
    const activeSigningKey = generateSigningKeyPair();
    const initialKek = crypto.randomBytes(32).toString('hex');
    return {
      schemaVersion: 1,
      companyName: 'AetherStack Labs, Inc.',
      jurisdiction: 'Delaware C-Corp',
      einMasked: 'XX-XXXX482',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      portalSecret: crypto.randomBytes(32).toString('hex'),
      signingKeys: {
        active: activeSigningKey,
        previous: null,
      },
      vaultKeys: {
        activeVersion: 'kek-v1',
        keys: {
          'kek-v1': initialKek,
        },
      },
      workspaceFreeze: {
        frozen: false,
        reason: '',
        updatedAt: null,
        updatedBy: null,
      },
      classFreezes: {},
      certificateSequence: 1000,
      grantSequence: 1000,
      consentSequence: 100,
      optionPool: {
        planName: '2026 Equity Incentive Plan',
        shareClassId: null,
        authorizedPoolShares: 0,
      },
      shareClasses: [],
      stakeholders: [],
      holdings: [],
      optionGrants: [],
      valuations409a: [],
      convertibles: [],
      boardConsents: [],
      waterfallSnapshots: [],
      waivers: [],
      vaultArtifacts: [],
      portals: [],
      revokedJtis: [],
      webhooks: [],
      webhookDeliveries: [],
      alerts: [],
      postureCerts: [],
      apiKeys: [],
      auditLog: [],
    };
  }

  load() {
    if (!this.filePath || !fs.existsSync(this.filePath)) {
      return false;
    }
    const raw = fs.readFileSync(this.filePath, 'utf8');
    if (!raw.trim()) return false;
    const parsed = JSON.parse(raw);
    this.state = { ...this.createEmptyState(), ...parsed };
    this.loadedFromDisk = true;
    return true;
  }

  save() {
    this.state.updatedAt = new Date().toISOString();
    if (!this.filePath) return;
    const dir = path.dirname(this.filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    const tmp = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmp, this.filePath);
  }

  nextCertificateNumber(prefix = 'CS') {
    this.state.certificateSequence = (Number(this.state.certificateSequence) || 1000) + 1;
    return `${prefix}-${String(this.state.certificateSequence).padStart(4, '0')}`;
  }

  nextGrantNumber() {
    this.state.grantSequence = (Number(this.state.grantSequence) || 1000) + 1;
    return `OPT-${String(this.state.grantSequence).padStart(4, '0')}`;
  }

  nextConsentNumber() {
    this.state.consentSequence = (Number(this.state.consentSequence) || 100) + 1;
    const year = new Date().getUTCFullYear();
    return `BC-${year}-${String(this.state.consentSequence).padStart(3, '0')}`;
  }

  getJwks() {
    const keys = [];
    if (this.state.signingKeys && this.state.signingKeys.active) {
      keys.push(this.state.signingKeys.active.publicJwk);
    }
    if (this.state.signingKeys && this.state.signingKeys.previous) {
      keys.push(this.state.signingKeys.previous.publicJwk);
    }
    return { keys };
  }

  rotateSigningKey(actor = 'system') {
    const prev = this.state.signingKeys.active;
    const next = generateSigningKeyPair();
    this.state.signingKeys = {
      active: next,
      previous: prev,
    };
    this.appendAudit({
      action: 'signing_key.rotated',
      actor,
      resourceType: 'signing_key',
      resourceId: next.kid,
      details: { previousKid: prev ? prev.kid : null, activeKid: next.kid },
    });
    this.save();
    return { activeKid: next.kid, previousKid: prev ? prev.kid : null };
  }

  appendAudit({ action, actor = 'system', resourceType = 'workspace', resourceId = '', details = {} }) {
    const log = this.state.auditLog;
    const prevHash = log.length > 0 ? log[log.length - 1].hash : '0'.repeat(64);
    const entry = {
      seq: log.length + 1,
      id: randomId('aud', 6),
      timestamp: new Date().toISOString(),
      action: String(action),
      actor: actorLabel(actor),
      resourceType: String(resourceType),
      resourceId: String(resourceId || ''),
      details: details || {},
      prevHash,
    };
    const body = canonicalJson({
      seq: entry.seq,
      id: entry.id,
      timestamp: entry.timestamp,
      action: entry.action,
      actor: entry.actor,
      resourceType: entry.resourceType,
      resourceId: entry.resourceId,
      details: entry.details,
      prevHash: entry.prevHash,
    });
    entry.hash = sha256Hex(body);
    log.push(entry);
    return entry;
  }

  verifyAuditChain() {
    const log = this.state.auditLog;
    let prevHash = '0'.repeat(64);
    for (let i = 0; i < log.length; i += 1) {
      const e = log[i];
      if (e.prevHash !== prevHash) {
        return { valid: false, brokenAtSeq: e.seq, reason: 'PREV_HASH_MISMATCH', totalEntries: log.length };
      }
      const body = canonicalJson({
        seq: e.seq,
        id: e.id,
        timestamp: e.timestamp,
        action: e.action,
        actor: e.actor,
        resourceType: e.resourceType,
        resourceId: e.resourceId,
        details: e.details,
        prevHash: e.prevHash,
      });
      const expected = sha256Hex(body);
      if (e.hash !== expected) {
        return { valid: false, brokenAtSeq: e.seq, reason: 'ENTRY_HASH_TAMPERED', totalEntries: log.length };
      }
      prevHash = e.hash;
    }
    return { valid: true, totalEntries: log.length, headHash: prevHash };
  }
}

module.exports = { CapForgeStore };
