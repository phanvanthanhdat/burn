import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { generateEd25519KeyRecord, generateId, hashSecret } from './security.js';

/**
 * Atomic JSON Persistence Store for H2SecForge.
 * Supports atomic tmp-file + rename persistence and isolated in-memory mode for tests.
 */

export function createDefaultState(options = {}) {
  const activeKey = generateEd25519KeyRecord('h2sf');
  const kek = crypto.randomBytes(32).toString('hex');
  const kekId = `kek-${crypto.randomBytes(4).toString('hex')}`;
  const totpSecret = options.totpSecret || crypto.randomBytes(20).toString('hex');
  const adminKey = options.adminKey || 'h2sf_admin_demo_key_2026';
  const operatorKey = options.operatorKey || 'h2sf_operator_demo_key_2026';
  const auditorKey = options.auditorKey || 'h2sf_auditor_demo_key_2026';

  return {
    meta: {
      product: 'H2SecForge',
      version: '1.0.0',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      emergencyFreeze: {
        active: false,
        reason: null,
        activatedBy: null,
        activatedAt: null,
      },
    },
    auth: {
      totpSecret,
      apiKeys: [
        { id: 'key_admin', role: 'admin', label: 'Primary Plant Security Admin', keyHash: hashSecret(adminKey), rawHint: adminKey.slice(0, 12) + '...' },
        { id: 'key_operator', role: 'operator', label: 'Electrolyzer & HRS OT Operator', keyHash: hashSecret(operatorKey), rawHint: operatorKey.slice(0, 12) + '...' },
        { id: 'key_auditor', role: 'auditor', label: 'External Notified-Body / NIS2 Auditor', keyHash: hashSecret(auditorKey), rawHint: auditorKey.slice(0, 12) + '...' },
      ],
    },
    signingKeys: [activeKey],
    revokedJtis: [],
    vault: {
      activeKekId: kekId,
      keks: { [kekId]: { id: kekId, hex: kek, createdAt: new Date().toISOString(), status: 'active' } },
      items: [],
    },
    facilities: [],
    assets: [],
    safetyGates: [],
    firmwareGates: [],
    rfnboBatches: [],
    incidents: [],
    controls: [],
    waivers: [],
    vendors: [],
    portalTokens: [],
    webhooks: [],
    webhookDeliveries: [],
    certificates: [],
    auditChain: [],
  };
}

export class AtomicStore {
  constructor(filePath = null, initialOptions = {}) {
    this.filePath = filePath;
    this.state = null;
    if (filePath && fs.existsSync(filePath)) {
      const raw = fs.readFileSync(filePath, 'utf8');
      this.state = JSON.parse(raw);
    } else {
      this.state = createDefaultState(initialOptions);
      if (filePath) this.save();
    }
  }

  getState() {
    return this.state;
  }

  getActiveSigningKey() {
    const active = this.state.signingKeys.find((k) => k.status === 'active');
    if (active) return active;
    const fresh = generateEd25519KeyRecord('h2sf');
    this.state.signingKeys.push(fresh);
    return fresh;
  }

  rotateSigningKey() {
    for (const k of this.state.signingKeys) {
      if (k.status === 'active') {
        k.status = 'retired';
        k.retiredAt = new Date().toISOString();
      }
    }
    const fresh = generateEd25519KeyRecord('h2sf');
    this.state.signingKeys.push(fresh);
    this.save();
    return fresh;
  }

  getJwks() {
    return {
      keys: this.state.signingKeys.map((k) => k.publicJwk),
    };
  }

  recordCertificate(certRecord) {
    this.state.certificates.push({
      id: generateId('cert'),
      certType: certRecord.certType,
      kid: certRecord.kid,
      jti: certRecord.jti,
      issuedAt: certRecord.issuedAt,
      payloadHash: certRecord.payloadHash,
      resourceId: certRecord.payload?.facilityId || certRecord.payload?.gateId || certRecord.payload?.batchId || certRecord.payload?.incidentId || null,
      token: certRecord.token,
    });
    this.save();
  }

  save() {
    this.state.meta.updatedAt = new Date().toISOString();
    if (!this.filePath) return;
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmpPath, this.filePath);
  }
}
