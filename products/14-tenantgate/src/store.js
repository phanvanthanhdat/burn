import fs from 'node:fs';
import path from 'node:path';
import {
  computeAuditHash,
  decryptSecret,
  deriveMasterKey,
  encryptSecret,
  generateEd25519KeyPair,
  randomId,
  randomToken,
  sha256Hex
} from './security.js';
import { createInitialState } from './seed.js';

export class TenantGateStore {
  constructor(options = {}) {
    this.dataFile = options.dataFile || null;
    this.masterSecret = options.masterSecret || process.env.TENANTGATE_MASTER_KEY || 'tenantgate-dev-master-key-change-in-prod';
    this.masterKeyBuffer = deriveMasterKey(this.masterSecret);
    this.adminApiKey = options.adminApiKey || process.env.TENANTGATE_ADMIN_KEY || 'tg_adm_dev_admin_key_2026';
    this.portalSecret = options.portalSecret || process.env.TENANTGATE_PORTAL_SECRET || randomToken('ptsec', 24);
    this.allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);
    this._saveTimer = null;
    this.state = this._loadOrInit();
  }

  _loadOrInit() {
    if (this.dataFile && fs.existsSync(this.dataFile)) {
      const raw = fs.readFileSync(this.dataFile, 'utf8');
      const parsed = JSON.parse(raw);
      // Ensure adminApiKey is recognized if env override changed
      const expectedHash = sha256Hex(this.adminApiKey);
      if (!parsed.apiKeys.some((k) => k.hash === expectedHash && !k.revokedAt)) {
        parsed.apiKeys.unshift({
          id: 'key_env_admin',
          name: 'Configured Admin Key',
          prefix: this.adminApiKey.slice(0, 12),
          hash: expectedHash,
          scopes: ['admin'],
          tenantId: null,
          revokedAt: null,
          createdAt: new Date().toISOString()
        });
      }
      if (parsed.portalSecretEncrypted) {
        try {
          this.portalSecret = decryptSecret(parsed.portalSecretEncrypted, this.masterKeyBuffer, 'system:portal_secret');
        } catch {
          // keep configured portalSecret
        }
      }
      return parsed;
    }

    const state = createInitialState({
      masterKeyBuffer: this.masterKeyBuffer,
      adminApiKey: this.adminApiKey,
      portalSecret: this.portalSecret
    });
    if (this.dataFile) {
      this._persistSync(state);
    }
    return state;
  }

  protectSecret(plaintext, aad = 'tenantgate:secret') {
    return encryptSecret(plaintext, this.masterKeyBuffer, aad);
  }

  revealSecret(envelope, aad = 'tenantgate:secret') {
    if (!envelope) return null;
    try {
      return decryptSecret(envelope, this.masterKeyBuffer, aad);
    } catch {
      return null;
    }
  }

  getSigningKeyByKid(kid) {
    if (!kid || this.state.signingKeys.active?.kid === kid) {
      return this.state.signingKeys.active;
    }
    return (this.state.signingKeys.previous || []).find((k) => k.kid === kid) || null;
  }

  getJwks() {
    const keys = [];
    if (this.state.signingKeys.active?.publicJwk) {
      keys.push(this.state.signingKeys.active.publicJwk);
    }
    for (const prev of this.state.signingKeys.previous || []) {
      if (prev.publicJwk) keys.push(prev.publicJwk);
    }
    return { keys };
  }

  rotateSigningKey(actor = 'admin') {
    const oldActive = this.state.signingKeys.active;
    const nextKey = generateEd25519KeyPair(randomId('tg_ed'));
    this.state.signingKeys.previous = [oldActive, ...(this.state.signingKeys.previous || [])].slice(0, 3);
    this.state.signingKeys.active = nextKey;
    this.appendAudit({
      category: 'security',
      action: 'keys.rotated',
      actor,
      resourceType: 'jwks',
      resourceId: nextKey.kid,
      summary: `Rotated JWT signing key from ${oldActive.kid} to ${nextKey.kid} (zero-downtime dual-key window)`,
      metadata: { previousKid: oldActive.kid, activeKid: nextKey.kid }
    });
    this.flushSync();
    return { activeKid: nextKey.kid, previousKid: oldActive.kid, jwksCount: this.getJwks().keys.length };
  }

  markReplayId(id) {
    if (!id) return;
    this.state.seenReplayIds.push(id);
    if (this.state.seenReplayIds.length > 2000) {
      this.state.seenReplayIds = this.state.seenReplayIds.slice(-1500);
    }
  }

  hasSeenReplayId(id) {
    return this.state.seenReplayIds.includes(id);
  }

  appendAudit({ tenantId = null, category = 'system', action, actor = 'system', resourceType = null, resourceId = null, summary = '', metadata = {} }) {
    const log = this.state.auditLog;
    const prevHash = log.length > 0 ? log[log.length - 1].hash : 'GENESIS';
    const entry = {
      seq: log.length + 1,
      id: randomId('aud'),
      ts: new Date().toISOString(),
      tenantId,
      category,
      action,
      actor,
      resourceType,
      resourceId,
      summary,
      metadata,
      prevHash
    };
    entry.hash = computeAuditHash(entry, prevHash);
    log.push(entry);
    this.scheduleSave();
    return entry;
  }

  createApiKey({ name, scopes = ['policy:check'], tenantId = null, prefix = 'tg_key', expiresAt = null }) {
    const rawKey = randomToken(prefix, 22);
    const rec = {
      id: randomId('key'),
      name: String(name || 'API Key').trim(),
      prefix: rawKey.slice(0, 14),
      hash: sha256Hex(rawKey),
      scopes: Array.isArray(scopes) && scopes.length > 0 ? scopes : ['policy:check'],
      tenantId: tenantId || null,
      expiresAt: expiresAt || null,
      revokedAt: null,
      createdAt: new Date().toISOString()
    };
    this.state.apiKeys.unshift(rec);
    this.scheduleSave();
    return { key: rawKey, record: rec };
  }

  authenticateApiKey(rawKey) {
    if (!rawKey || typeof rawKey !== 'string') return null;
    const hash = sha256Hex(rawKey.trim());
    const rec = this.state.apiKeys.find((k) => k.hash === hash && !k.revokedAt);
    if (!rec) return null;
    if (rec.expiresAt && Date.now() > Date.parse(rec.expiresAt)) return null;
    return rec;
  }

  scheduleSave() {
    if (!this.dataFile) return;
    if (this._saveTimer) return;
    this._saveTimer = setTimeout(() => {
      this._saveTimer = null;
      this.flushSync();
    }, 60);
    this._saveTimer.unref?.();
  }

  flushSync() {
    if (this._saveTimer) {
      clearTimeout(this._saveTimer);
      this._saveTimer = null;
    }
    if (!this.dataFile) return;
    this._persistSync(this.state);
  }

  _persistSync(stateObj) {
    const dir = path.dirname(this.dataFile);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = `${this.dataFile}.${process.pid}.${Date.now()}.tmp`;
    const serialized = JSON.stringify(stateObj, null, 2);
    fs.writeFileSync(tmp, serialized, 'utf8');
    try {
      fs.renameSync(tmp, this.dataFile);
    } catch {
      fs.writeFileSync(this.dataFile, serialized, 'utf8');
      try {
        fs.unlinkSync(tmp);
      } catch {
        // ignore
      }
    }
  }
}
