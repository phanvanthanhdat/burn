import fs from 'node:fs';
import path from 'node:path';
import { computeAuditHash, deriveMasterKey, randomId } from './security.js';
import { buildSeedState } from './seed.js';

export class PromptGuardStore {
  constructor({ dataFile = null, vaultKey = null, seed = true } = {}) {
    this.dataFile = dataFile;
    this.masterKey = deriveMasterKey(vaultKey);
    this.state = null;
    this.load({ seed });
  }

  load({ seed = true } = {}) {
    if (this.dataFile && fs.existsSync(this.dataFile)) {
      const raw = fs.readFileSync(this.dataFile, 'utf8');
      this.state = JSON.parse(raw);
      // Ensure expected arrays exist on older files
      this.state.tenants ||= [];
      this.state.policies ||= [];
      this.state.routes ||= [];
      this.state.schemas ||= [];
      this.state.tokens ||= [];
      this.state.webhooks ||= [];
      this.state.webhookDeliveries ||= [];
      this.state.vaultSessions ||= [];
      this.state.inspections ||= [];
      this.state.auditLog ||= [];
      return;
    }

    this.state = seed
      ? buildSeedState()
      : {
          schemaVersion: 1,
          portalSigningSecret: randomId('portal_sec'),
          tenants: [],
          policies: [],
          routes: [],
          schemas: [],
          tokens: [],
          webhooks: [],
          webhookDeliveries: [],
          vaultSessions: [],
          inspections: [],
          auditLog: []
        };
    this.persist();
  }

  persist() {
    if (!this.dataFile) return;
    const dir = path.dirname(this.dataFile);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = `${this.dataFile}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmp, this.dataFile);
  }

  appendAudit({ tenantId = null, action, actor = 'admin', decision = 'ALLOW', summary = '', metadata = {} }) {
    const log = this.state.auditLog;
    const prevHash = log.length > 0 ? log[log.length - 1].hash : 'GENESIS';
    const entry = {
      seq: log.length + 1,
      id: randomId('aud'),
      ts: new Date().toISOString(),
      tenantId,
      action,
      actor,
      decision,
      summary: String(summary || '').slice(0, 300),
      metadata,
      prevHash
    };
    entry.hash = computeAuditHash(entry, prevHash);
    log.push(entry);
    this.persist();
    return entry;
  }

  recordInspection(inspection) {
    const item = {
      id: inspection.id || randomId('ins'),
      ts: inspection.ts || new Date().toISOString(),
      ...inspection
    };
    this.state.inspections.unshift(item);
    if (this.state.inspections.length > 500) {
      this.state.inspections.length = 500;
    }
    this.persist();
    return item;
  }

  recordWebhookDelivery(delivery) {
    this.state.webhookDeliveries.unshift(delivery);
    if (this.state.webhookDeliveries.length > 200) {
      this.state.webhookDeliveries.length = 200;
    }
    this.persist();
    return delivery;
  }

  addVaultSession(session) {
    this.state.vaultSessions.unshift(session);
    if (this.state.vaultSessions.length > 500) {
      this.state.vaultSessions.length = 500;
    }
    this.persist();
    return session;
  }

  getVaultSession(sessionId) {
    return this.state.vaultSessions.find((s) => s.id === sessionId) || null;
  }

  burnVaultSession(sessionId) {
    const session = this.getVaultSession(sessionId);
    if (!session) return null;
    session.burnedAt = new Date().toISOString();
    // Cryptographically erase ciphertext payload on burn
    session.envelope = null;
    this.persist();
    return session;
  }

  sweepExpiredVaults(nowMs = Date.now()) {
    let purged = 0;
    for (const s of this.state.vaultSessions) {
      if (!s.burnedAt && new Date(s.expiresAt).getTime() <= nowMs) {
        s.burnedAt = new Date(nowMs).toISOString();
        s.envelope = null;
        purged += 1;
      }
    }
    if (purged > 0) this.persist();
    return { purged };
  }

  getTenant(tenantId) {
    return this.state.tenants.find((t) => t.id === tenantId) || null;
  }

  getPolicyForTenant(tenantId, explicitPolicyId = null) {
    if (explicitPolicyId) {
      const p = this.state.policies.find((x) => x.id === explicitPolicyId);
      if (p) return p;
    }
    const tenant = this.getTenant(tenantId);
    if (tenant?.activePolicyId) {
      const p = this.state.policies.find((x) => x.id === tenant.activePolicyId);
      if (p) return p;
    }
    return this.state.policies[0] || {
      id: 'pol_default',
      name: 'Default Policy',
      mode: 'enforce',
      warnThreshold: 35,
      blockThreshold: 60,
      piiEnabled: true,
      rehydrateResponses: true,
      ephemeralVault: false,
      vaultTtlSeconds: 900,
      entityActions: {},
      allowedModels: [],
      blockMarkdownExfil: true,
      outboundDlp: true,
      autoRepairSchema: true,
      canaryTokens: [],
      customRules: []
    };
  }

  resetDailyUsageIfNeeded(tenant) {
    if (!tenant) return;
    const today = new Date().toISOString().slice(0, 10);
    if (tenant.usageDate !== today) {
      tenant.usageDate = today;
      tenant.tokensUsedToday = 0;
      tenant.spendUsdToday = 0;
    }
  }

  recordTenantUsage(tenantId, tokensDelta, costDeltaUsd) {
    const tenant = this.getTenant(tenantId);
    if (!tenant) return;
    this.resetDailyUsageIfNeeded(tenant);
    tenant.tokensUsedToday = (Number(tenant.tokensUsedToday) || 0) + (Number(tokensDelta) || 0);
    tenant.spendUsdToday = Number(((Number(tenant.spendUsdToday) || 0) + (Number(costDeltaUsd) || 0)).toFixed(6));
    this.persist();
  }
}
