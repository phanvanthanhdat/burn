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

class ApprovalForgeStore {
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
      workspaceName: 'ApprovalForge Procurement Studio',
      currency: 'USD',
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
      poSequence: 1000,
      doaPolicies: [],
      budgets: [],
      delegations: [],
      requisitions: [],
      purchaseOrders: [],
      goodsReceipts: [],
      invoices: [],
      matches: [],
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

  nextPoNumber() {
    this.state.poSequence = (Number(this.state.poSequence) || 1000) + 1;
    const year = new Date().getUTCFullYear();
    return `PO-${year}-${String(this.state.poSequence).padStart(4, '0')}`;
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
    const prevEntry = this.state.auditLog[this.state.auditLog.length - 1];
    const prevHash = prevEntry ? prevEntry.entryHash : 'GENESIS';
    const seq = this.state.auditLog.length + 1;
    const timestamp = new Date().toISOString();
    const base = {
      id: randomId('aud', 6),
      seq,
      timestamp,
      action: String(action),
      actor: actorLabel(actor),
      resourceType: String(resourceType),
      resourceId: String(resourceId || ''),
      details: details || {},
      prevHash,
    };
    const entryHash = sha256Hex(canonicalJson(base));
    const entry = { ...base, entryHash };
    this.state.auditLog.push(entry);
    return entry;
  }

  verifyAuditChain() {
    let expectedPrev = 'GENESIS';
    for (let i = 0; i < this.state.auditLog.length; i += 1) {
      const entry = this.state.auditLog[i];
      if (entry.prevHash !== expectedPrev) {
        return { valid: false, brokenAtSeq: entry.seq, reason: 'PREV_HASH_MISMATCH' };
      }
      const { entryHash, ...base } = entry;
      const computed = sha256Hex(canonicalJson(base));
      if (computed !== entryHash) {
        return { valid: false, brokenAtSeq: entry.seq, reason: 'ENTRY_HASH_TAMPERED' };
      }
      expectedPrev = entryHash;
    }
    return { valid: true, totalEntries: this.state.auditLog.length };
  }
}

module.exports = {
  ApprovalForgeStore,
};
