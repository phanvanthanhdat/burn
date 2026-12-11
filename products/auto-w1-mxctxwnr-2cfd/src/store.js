import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createEd25519KeyPair, generateSecretBase32, sha256Hex, canonicalJson } from './security.js';

export class SubseaStore {
  constructor(dataFilePath = null) {
    this.dataFilePath = dataFilePath;
    this.state = null;
    this.loadOrInit();
  }

  createInitialState() {
    const initialEd25519 = createEd25519KeyPair('subsea-ed25519-v1');
    const initialKekId = 'kek-subsea-v1';
    const initialKekHex = crypto.randomBytes(32).toString('hex');
    return {
      schema_version: '1.0.0',
      product: 'SubseaSecForge',
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      totp_secret: generateSecretBase32(20),
      emergency_freeze: {
        active: false,
        reason: null,
        activated_by: null,
        activated_at: null
      },
      keys: {
        active_kid: initialEd25519.kid,
        ed25519: [initialEd25519],
        active_kek_id: initialKekId,
        keks: [
          {
            kek_id: initialKekId,
            key_hex: initialKekHex,
            status: 'ACTIVE',
            created_at: new Date().toISOString()
          }
        ]
      },
      cables: [],
      gate_evaluations: [],
      firmware_releases: [],
      telemetry_samples: [],
      maritime_intrusions: [],
      incidents: [],
      controls: [],
      waivers: [],
      vendors: [],
      vault_records: [],
      certificates: [],
      portal_tokens: [],
      revoked_jtis: [],
      webhooks: [],
      webhook_deliveries: [],
      audit_ledger: []
    };
  }

  loadOrInit() {
    if (this.dataFilePath && fs.existsSync(this.dataFilePath)) {
      try {
        const raw = fs.readFileSync(this.dataFilePath, 'utf8');
        this.state = JSON.parse(raw);
        return;
      } catch {
        // Fallback to clean state if unreadable
      }
    }
    this.state = this.createInitialState();
    this.save();
  }

  save() {
    this.state.updated_at = new Date().toISOString();
    if (!this.dataFilePath) return;
    const dir = path.dirname(this.dataFilePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    const tmp = `${this.dataFilePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmp, this.dataFilePath);
  }

  getActiveSigningKey() {
    const active = this.state.keys.ed25519.find((k) => k.kid === this.state.keys.active_kid);
    return active || this.state.keys.ed25519[0];
  }

  rotateSigningKey() {
    const current = this.getActiveSigningKey();
    if (current) current.status = 'RETIRED';
    const nextNum = this.state.keys.ed25519.length + 1;
    const fresh = createEd25519KeyPair(`subsea-ed25519-v${nextNum}`);
    this.state.keys.ed25519.push(fresh);
    this.state.keys.active_kid = fresh.kid;
    this.appendAudit('CRYPTO_KEY_ROTATED', 'system', { old_kid: current?.kid || null, new_kid: fresh.kid });
    this.save();
    return fresh;
  }

  getJwks() {
    return {
      keys: this.state.keys.ed25519.map((k) => ({ ...k.jwk, status: k.status }))
    };
  }

  getActiveKek() {
    return this.state.keys.keks.find((k) => k.kek_id === this.state.keys.active_kek_id);
  }

  getKekById(kekId) {
    return this.state.keys.keks.find((k) => k.kek_id === kekId);
  }

  appendAudit(eventType, actor, details = {}) {
    const prev = this.state.audit_ledger[this.state.audit_ledger.length - 1];
    const prevHash = prev ? prev.hash : '0'.repeat(64);
    const seq = this.state.audit_ledger.length + 1;
    const timestamp = new Date().toISOString();
    const entryBase = {
      seq,
      timestamp,
      event_type: eventType,
      actor: String(actor || 'operator'),
      details,
      prev_hash: prevHash
    };
    const hash = sha256Hex(canonicalJson(entryBase));
    const entry = { ...entryBase, hash };
    this.state.audit_ledger.push(entry);
    return entry;
  }

  verifyAuditChain() {
    let expectedPrev = '0'.repeat(64);
    for (let i = 0; i < this.state.audit_ledger.length; i += 1) {
      const entry = this.state.audit_ledger[i];
      if (entry.seq !== i + 1 || entry.prev_hash !== expectedPrev) {
        return { valid: false, broken_at_seq: entry.seq, reason: 'PREV_HASH_OR_SEQ_MISMATCH' };
      }
      const { hash, ...rest } = entry;
      const computed = sha256Hex(canonicalJson(rest));
      if (computed !== hash) {
        return { valid: false, broken_at_seq: entry.seq, reason: 'HASH_TAMPERED' };
      }
      expectedPrev = hash;
    }
    return { valid: true, total_entries: this.state.audit_ledger.length, tip_hash: expectedPrev };
  }

  recordCertificate(certObj) {
    this.state.certificates.push({
      jti: certObj.jti,
      prefix: certObj.prefix,
      kid: certObj.kid,
      issued_at: certObj.issued_at,
      subject: certObj.payload.cable_system_id || certObj.payload.subject || certObj.payload.incident_id || 'platform',
      certificate: certObj.certificate
    });
    return certObj;
  }
}
