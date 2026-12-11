import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  AUDIT_GENESIS_HASH,
  createAuditEntry,
  generateEd25519KeyRecord,
  generateTotpSecret,
} from './security.js';

/**
 * CCUSSecForge Atomic JSON Persistence Store
 * Zero-dependency write-rename atomic persistence with in-memory snapshot,
 * automatic key bootstrap (Ed25519 JWKS + AES-256-GCM KEKs + TOTP 2FA secret),
 * and tamper-evident SHA-256 hash-chained audit ledger.
 */

export function createStore({ dataFile, seedFn } = {}) {
  const resolvedPath = dataFile ? path.resolve(dataFile) : null;

  function createEmptyState() {
    const signingKey = generateEd25519KeyRecord('ccsf');
    const initialKek = {
      kekId: `kek-${crypto.randomBytes(4).toString('hex')}`,
      keyHex: crypto.randomBytes(32).toString('hex'),
      createdAt: new Date().toISOString(),
      status: 'active',
    };
    return {
      schemaVersion: 1,
      product: 'CCUSSecForge',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      emergencyFreeze: {
        active: false,
        reason: null,
        activatedBy: null,
        activatedAt: null,
      },
      totpSecret: generateTotpSecret(),
      signingKeys: [signingKey],
      vaultKeks: [initialKek],
      facilities: [],
      safetyEvaluations: [],
      firmwareReleases: [],
      mrvBatches: [],
      incidents: [],
      controlAssessments: {},
      waivers: [],
      evidenceVault: [],
      portalSessions: [],
      revokedJtis: [],
      webhooks: [],
      webhookDeliveries: [],
      certificates: [],
      auditLedger: [],
    };
  }

  let state = null;

  if (resolvedPath && fs.existsSync(resolvedPath)) {
    try {
      const raw = fs.readFileSync(resolvedPath, 'utf8');
      state = JSON.parse(raw);
    } catch {
      state = createEmptyState();
    }
  } else {
    state = createEmptyState();
    if (typeof seedFn === 'function') {
      seedFn(state);
    }
    if (resolvedPath) {
      persist();
    }
  }

  function persist() {
    state.updatedAt = new Date().toISOString();
    if (!resolvedPath) return;
    const dir = path.dirname(resolvedPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    const tmpFile = `${resolvedPath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(state, null, 2), 'utf8');
    fs.renameSync(tmpFile, resolvedPath);
  }

  function getActiveSigningKey() {
    const active = state.signingKeys.find((k) => k.status === 'active');
    if (active) return active;
    const fresh = generateEd25519KeyRecord('ccsf');
    state.signingKeys.push(fresh);
    persist();
    return fresh;
  }

  function rotateSigningKey(actor = 'admin') {
    for (const k of state.signingKeys) {
      if (k.status === 'active') {
        k.status = 'retired';
        k.retiredAt = new Date().toISOString();
      }
    }
    const fresh = generateEd25519KeyRecord('ccsf');
    state.signingKeys.push(fresh);
    appendAudit('SIGNING_KEY_ROTATED', actor, fresh.kid, {
      totalKeys: state.signingKeys.length,
    });
    persist();
    return fresh;
  }

  function getActiveKek() {
    const active = state.vaultKeks.find((k) => k.status === 'active');
    if (active) return active;
    const fresh = {
      kekId: `kek-${crypto.randomBytes(4).toString('hex')}`,
      keyHex: crypto.randomBytes(32).toString('hex'),
      createdAt: new Date().toISOString(),
      status: 'active',
    };
    state.vaultKeks.push(fresh);
    persist();
    return fresh;
  }

  function appendAudit(eventType, actor, resourceId, details = {}) {
    const prevHash = state.auditLedger.length
      ? state.auditLedger[state.auditLedger.length - 1].hash
      : AUDIT_GENESIS_HASH;
    const entry = createAuditEntry(prevHash, eventType, actor, resourceId, details);
    state.auditLedger.push(entry);
    return entry;
  }

  function recordCertificate(certObj) {
    state.certificates.push({
      jti: certObj.jti,
      certType: certObj.certType,
      kid: certObj.kid,
      issuedAt: certObj.issuedAt,
      payloadHash: certObj.payloadHash,
      token: certObj.token,
    });
    return certObj;
  }

  function getRevokedJtiSet() {
    return new Set(state.revokedJtis || []);
  }

  return {
    getState: () => state,
    persist,
    getActiveSigningKey,
    rotateSigningKey,
    getActiveKek,
    appendAudit,
    recordCertificate,
    getRevokedJtiSet,
    getJwks: () => ({
      keys: state.signingKeys.map((k) => ({ ...k.publicJwk, status: k.status })),
    }),
  };
}
