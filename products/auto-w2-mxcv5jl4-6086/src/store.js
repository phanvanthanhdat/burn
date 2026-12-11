import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { buildSeedState } from './seed.js';
import { canonicalJson, sha256Hex } from './security.js';

/* ============================================================================
 * DroneSecForge Atomic JSON Store & SHA-256 Chained Tamper-Evident Audit Log
 * ============================================================================ */

export class DroneSecStore {
  constructor(filePath = null) {
    this.filePath = filePath;
    this.state = null;
    this.loadOrInit();
  }

  loadOrInit() {
    if (this.filePath && fs.existsSync(this.filePath)) {
      const raw = fs.readFileSync(this.filePath, 'utf8');
      this.state = JSON.parse(raw);
      return;
    }
    this.state = buildSeedState();
    this.appendAudit('SYSTEM_INIT', 'SYSTEM', { version: '1.0.0', fleets: this.state.fleets.length });
    this.save();
  }

  save() {
    if (!this.filePath) return;
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = `${this.filePath}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmp, this.filePath);
  }

  getActiveSigningKey() {
    const key = this.state.signingKeys.find((k) => k.status === 'ACTIVE');
    if (!key) throw new Error('No active Ed25519 signing key found');
    return key;
  }

  appendAudit(action, actor, details = {}) {
    const log = this.state.auditLog;
    const prevHash = log.length > 0 ? log[log.length - 1].entryHash : '0'.repeat(64);
    const entry = {
      seq: log.length + 1,
      id: `aud-${crypto.randomBytes(6).toString('hex')}`,
      ts: new Date().toISOString(),
      action,
      actor,
      details,
      prevHash,
    };
    entry.entryHash = sha256Hex(canonicalJson(entry));
    log.push(entry);
    this.save();
    return entry;
  }

  verifyAuditChain() {
    const log = this.state.auditLog || [];
    let expectedPrev = '0'.repeat(64);
    for (let i = 0; i < log.length; i += 1) {
      const item = log[i];
      if (item.prevHash !== expectedPrev) {
        return { valid: false, brokenAtSeq: item.seq, reason: 'prevHash mismatch' };
      }
      const { entryHash, ...withoutHash } = item;
      const computed = sha256Hex(canonicalJson(withoutHash));
      if (computed !== entryHash) {
        return { valid: false, brokenAtSeq: item.seq, reason: 'entryHash tamper detected' };
      }
      expectedPrev = entryHash;
    }
    return {
      valid: true,
      entriesVerified: log.length,
      headHash: expectedPrev,
    };
  }
}
