import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { RateLimiterEngine, normalizePolicy } from './limiter-engine.js';
import { WalletLedgerEngine, GENESIS_HASH, canonicalJson, fromMicro } from './wallet-ledger.js';
import { MeteringEngine, DEFAULT_PRICING_RULES } from './metering-engine.js';
import { generateToken, hashToken } from './security.js';
import { seedDemoData } from './seed.js';

export class RateShieldStore {
  constructor({ dataFile = null, seedDemo = true } = {}) {
    this.dataFile = dataFile;
    this.plans = new Map();
    this.tenants = new Map();
    this.policies = new Map();
    this.tokens = new Map();
    this.webhooks = new Map();
    this.webhookDeliveries = [];
    this.decisionHistory = [];
    this.decisionCounters = { allowed: 0, blocked: 0 };
    this.auditLog = [];
    this.limiterEngine = new RateLimiterEngine();
    this.walletEngine = new WalletLedgerEngine();
    this.meteringEngine = new MeteringEngine({ pricingRules: DEFAULT_PRICING_RULES });
    this._saveTimer = null;

    const loaded = this._loadFromDisk();
    if (!loaded && seedDemo) {
      seedDemoData(this);
      this.flushSync();
    }
  }

  _loadFromDisk() {
    if (!this.dataFile || !fs.existsSync(this.dataFile)) return false;
    try {
      const raw = fs.readFileSync(this.dataFile, 'utf8');
      if (!raw.trim()) return false;
      const parsed = JSON.parse(raw);

      this.plans = new Map((parsed.plans || []).map((p) => [p.id, p]));
      this.tenants = new Map((parsed.tenants || []).map((t) => [t.id, t]));
      this.policies = new Map((parsed.policies || []).map((p) => [p.id, p]));
      this.tokens = new Map((parsed.tokens || []).map((t) => [t.id, t]));
      this.webhooks = new Map((parsed.webhooks || []).map((w) => [w.id, w]));
      this.webhookDeliveries = Array.isArray(parsed.webhookDeliveries) ? parsed.webhookDeliveries : [];
      this.decisionHistory = Array.isArray(parsed.decisionHistory) ? parsed.decisionHistory : [];
      this.decisionCounters = parsed.decisionCounters || { allowed: 0, blocked: 0 };
      this.auditLog = Array.isArray(parsed.auditLog) ? parsed.auditLog : [];

      this.limiterEngine = new RateLimiterEngine(parsed.limiterState || {});
      this.walletEngine = new WalletLedgerEngine(parsed.walletState || {});
      this.meteringEngine = new MeteringEngine(parsed.meteringState || {});
      return true;
    } catch {
      return false;
    }
  }

  serialize() {
    return {
      version: 1,
      savedAt: new Date().toISOString(),
      plans: [...this.plans.values()],
      tenants: [...this.tenants.values()],
      policies: [...this.policies.values()],
      tokens: [...this.tokens.values()],
      webhooks: [...this.webhooks.values()],
      webhookDeliveries: this.webhookDeliveries.slice(-300),
      decisionHistory: this.decisionHistory.slice(-300),
      decisionCounters: this.decisionCounters,
      auditLog: this.auditLog.slice(-1000),
      limiterState: this.limiterEngine.exportState(),
      walletState: this.walletEngine.exportState(),
      meteringState: this.meteringEngine.exportState()
    };
  }

  scheduleSave() {
    if (!this.dataFile) return;
    if (this._saveTimer) clearTimeout(this._saveTimer);
    this._saveTimer = setTimeout(() => {
      this._saveTimer = null;
      this.flushSync();
    }, 150);
    this._saveTimer.unref?.();
  }

  flushSync() {
    if (!this.dataFile) return;
    if (this._saveTimer) {
      clearTimeout(this._saveTimer);
      this._saveTimer = null;
    }
    const dir = path.dirname(this.dataFile);
    fs.mkdirSync(dir, { recursive: true });
    const tmpFile = `${this.dataFile}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(this.serialize(), null, 2), 'utf8');
    fs.renameSync(tmpFile, this.dataFile);
  }

  // ---- Tamper-Evident Admin Audit Chain ----

  appendAudit({ actor = 'system', action, resourceType, resourceId = null, details = {} }) {
    const seq = this.auditLog.length + 1;
    const prevHash = this.auditLog.length > 0 ? this.auditLog[this.auditLog.length - 1].hash : GENESIS_HASH;
    const entry = {
      seq,
      id: `aud_${crypto.randomBytes(6).toString('hex')}`,
      timestamp: new Date().toISOString(),
      actor,
      action,
      resourceType,
      resourceId,
      details,
      prevHash
    };
    entry.hash = crypto
      .createHash('sha256')
      .update(canonicalJson({
        seq: entry.seq,
        id: entry.id,
        timestamp: entry.timestamp,
        actor: entry.actor,
        action: entry.action,
        resourceType: entry.resourceType,
        resourceId: entry.resourceId,
        details: entry.details,
        prevHash
      }))
      .digest('hex');

    this.auditLog.push(entry);
    this.scheduleSave();
    return entry;
  }

  verifyAuditChain() {
    let prevHash = GENESIS_HASH;
    const errors = [];
    for (let i = 0; i < this.auditLog.length; i++) {
      const e = this.auditLog[i];
      if (e.prevHash !== prevHash) errors.push(`Audit chain break at seq ${e.seq}`);
      const expected = crypto
        .createHash('sha256')
        .update(canonicalJson({
          seq: e.seq,
          id: e.id,
          timestamp: e.timestamp,
          actor: e.actor,
          action: e.action,
          resourceType: e.resourceType,
          resourceId: e.resourceId,
          details: e.details,
          prevHash
        }))
        .digest('hex');
      if (e.hash !== expected) errors.push(`Tampered audit entry at seq ${e.seq}`);
      prevHash = e.hash;
    }
    return { valid: errors.length === 0, count: this.auditLog.length, headHash: prevHash, errors };
  }

  // ---- Plans ----

  listPlans() {
    return [...this.plans.values()];
  }

  getPlan(id) {
    return this.plans.get(id) || null;
  }

  upsertPlan(input, actor = 'system') {
    const id = String(input.id || `plan_${crypto.randomBytes(4).toString('hex')}`)
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_-]/g, '-');
    const existing = this.plans.get(id);
    const plan = {
      id,
      name: String(input.name || id).trim().slice(0, 100),
      monthlyPriceUsd: Math.max(0, Number(input.monthlyPriceUsd) || 0),
      includedMonthlyCredits: Math.max(0, Number(input.includedMonthlyCredits) || 0),
      monthlyQuotaCredits: Math.max(0, Number(input.monthlyQuotaCredits) || Number(input.includedMonthlyCredits) || 0),
      overagePolicy: input.overagePolicy === 'soft_overage' ? 'soft_overage' : 'hard_block',
      overageCapCredits: Math.max(0, Number(input.overageCapCredits) || 0),
      overagePricePer1kCreditsUsd: Math.max(0, Number(input.overagePricePer1kCreditsUsd) || 0),
      defaultRpm: Math.max(1, Math.floor(Number(input.defaultRpm) || 60)),
      defaultConcurrency: Math.max(1, Math.floor(Number(input.defaultConcurrency) || 10)),
      createdAt: existing?.createdAt || new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };
    this.plans.set(id, plan);
    this.appendAudit({ actor, action: existing ? 'plan.updated' : 'plan.created', resourceType: 'plan', resourceId: id, details: { name: plan.name } });
    return plan;
  }

  deletePlan(id, actor = 'system') {
    if (!this.plans.has(id)) return false;
    this.plans.delete(id);
    this.appendAudit({ actor, action: 'plan.deleted', resourceType: 'plan', resourceId: id });
    return true;
  }

  // ---- Tenants ----

  listTenants() {
    return [...this.tenants.values()];
  }

  getTenant(id) {
    return this.tenants.get(id) || null;
  }

  upsertTenant(input, actor = 'system') {
    const id = String(input.id || `tnt_${crypto.randomBytes(4).toString('hex')}`)
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_-]/g, '-');
    const existing = this.tenants.get(id);
    const planId = input.planId || existing?.planId || this.listPlans()[0]?.id || 'starter';
    const plan = this.getPlan(planId);

    const tenant = {
      id,
      name: String(input.name || id).trim().slice(0, 120),
      planId,
      email: String(input.email || existing?.email || '').trim().slice(0, 160),
      status: ['active', 'suspended'].includes(input.status) ? input.status : (existing?.status || 'active'),
      metadata: input.metadata || existing?.metadata || {},
      createdAt: existing?.createdAt || new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };

    this.tenants.set(id, tenant);
    this.walletEngine.ensureWallet(id, {
      updateConfig: true,
      overagePolicy: input.overagePolicy || plan?.overagePolicy || 'hard_block',
      overageCapCredits: input.overageCapCredits !== undefined ? input.overageCapCredits : (plan?.overageCapCredits ?? 0),
      lowBalanceThresholdCredits: input.lowBalanceThresholdCredits !== undefined ? input.lowBalanceThresholdCredits : 100
    });

    this.appendAudit({ actor, action: existing ? 'tenant.updated' : 'tenant.created', resourceType: 'tenant', resourceId: id, details: { planId, status: tenant.status } });
    return tenant;
  }

  deleteTenant(id, actor = 'system') {
    if (!this.tenants.has(id)) return false;
    this.tenants.delete(id);
    this.appendAudit({ actor, action: 'tenant.deleted', resourceType: 'tenant', resourceId: id });
    return true;
  }

  // ---- Policies ----

  listPolicies({ tenantId = null, planId = null } = {}) {
    return [...this.policies.values()].filter((p) => {
      if (tenantId && p.scope === 'tenant' && p.tenantId !== tenantId) return false;
      if (planId && p.scope === 'plan' && p.planId !== planId) return false;
      return true;
    });
  }

  getApplicablePolicies(tenantId) {
    const tenant = this.getTenant(tenantId);
    const planId = tenant?.planId || null;
    return [...this.policies.values()].filter((p) => {
      if (!p.enabled) return false;
      if (p.scope === 'global') return true;
      if (p.scope === 'plan' && planId && p.planId === planId) return true;
      if (p.scope === 'tenant' && tenantId && p.tenantId === tenantId) return true;
      return false;
    });
  }

  upsertPolicy(input, actor = 'system') {
    const existing = input.id ? this.policies.get(input.id) : null;
    const pol = normalizePolicy({ ...existing, ...input });
    this.policies.set(pol.id, pol);
    this.appendAudit({
      actor,
      action: existing ? 'policy.updated' : 'policy.created',
      resourceType: 'policy',
      resourceId: pol.id,
      details: { name: pol.name, algorithm: pol.algorithm, limit: pol.limit, windowSec: pol.windowSec }
    });
    return pol;
  }

  deletePolicy(id, actor = 'system') {
    if (!this.policies.has(id)) return false;
    this.policies.delete(id);
    this.appendAudit({ actor, action: 'policy.deleted', resourceType: 'policy', resourceId: id });
    return true;
  }

  // ---- Decision Tracking ----

  recordDecision({ tenantId, identifier, resource, cost, allowed, limitingPolicy, walletBlocked = false }) {
    if (allowed) this.decisionCounters.allowed += 1;
    else this.decisionCounters.blocked += 1;

    const item = {
      id: `dec_${crypto.randomBytes(5).toString('hex')}`,
      timestamp: new Date().toISOString(),
      tenantId,
      identifier: identifier || tenantId,
      resource,
      cost,
      allowed,
      walletBlocked,
      policyName: limitingPolicy?.policyName || (walletBlocked ? 'Prepaid Wallet Gate' : 'Unlimited'),
      algorithm: limitingPolicy?.algorithm || (walletBlocked ? 'credit_wallet' : 'none'),
      remaining: limitingPolicy?.remaining ?? null,
      limit: limitingPolicy?.limit ?? null
    };
    this.decisionHistory.push(item);
    if (this.decisionHistory.length > 300) {
      this.decisionHistory = this.decisionHistory.slice(-300);
    }
    this.scheduleSave();
    return item;
  }

  // ---- Scoped API Tokens ----

  listTokens() {
    return [...this.tokens.values()].map(({ tokenHash, ...pub }) => pub);
  }

  findTokenByHash(tokenHash) {
    for (const t of this.tokens.values()) {
      if (t.tokenHash === tokenHash) return t;
    }
    return null;
  }

  touchTokenUsage(id) {
    const t = this.tokens.get(id);
    if (t) {
      t.lastUsedAt = new Date().toISOString();
      t.usageCount = (t.usageCount || 0) + 1;
    }
  }

  createToken({ name, scopes = ['check', 'meter', 'read'], tenantId = '*', expiresInDays = null }, actor = 'system') {
    const plaintext = generateToken('rs_tok_');
    const id = `tok_${crypto.randomBytes(6).toString('hex')}`;
    const validScopes = ['check', 'meter', 'wallet', 'read', 'export', 'manage', 'admin'];
    const cleanScopes = Array.isArray(scopes) ? scopes.filter((s) => validScopes.includes(s)) : ['check', 'read'];
    if (cleanScopes.length === 0) cleanScopes.push('read');

    const record = {
      id,
      name: String(name || 'Service Token').trim().slice(0, 100),
      prefix: plaintext.slice(0, 14),
      tokenHash: hashToken(plaintext),
      scopes: cleanScopes,
      tenantId: tenantId || '*',
      createdAt: new Date().toISOString(),
      expiresAt: expiresInDays ? new Date(Date.now() + Number(expiresInDays) * 86400_000).toISOString() : null,
      revokedAt: null,
      lastUsedAt: null,
      usageCount: 0
    };
    this.tokens.set(id, record);
    this.appendAudit({ actor, action: 'token.created', resourceType: 'token', resourceId: id, details: { name: record.name, scopes: cleanScopes, tenantId: record.tenantId } });
    const { tokenHash, ...pub } = record;
    return { token: plaintext, record: pub };
  }

  revokeToken(id, actor = 'system') {
    const t = this.tokens.get(id);
    if (!t) return null;
    t.revokedAt = new Date().toISOString();
    this.appendAudit({ actor, action: 'token.revoked', resourceType: 'token', resourceId: id });
    const { tokenHash, ...pub } = t;
    return pub;
  }

  // ---- Webhooks ----

  listWebhooks({ redactSecrets = false } = {}) {
    return [...this.webhooks.values()].map((w) => {
      if (!redactSecrets) return w;
      return {
        ...w,
        secret: w.secret ? `${w.secret.slice(0, 10)}••••` : '',
        previousSecret: w.previousSecret ? `${w.previousSecret.slice(0, 10)}••••` : null
      };
    });
  }

  getWebhook(id) {
    return this.webhooks.get(id) || null;
  }

  createWebhook({ name, url, events = ['*'], tenantId = '*', enabled = true }, actor = 'system') {
    const id = `wh_${crypto.randomBytes(6).toString('hex')}`;
    const secret = generateToken('rs_whsec_');
    const record = {
      id,
      name: String(name || 'Alert Webhook').trim().slice(0, 100),
      url: String(url).trim(),
      events: Array.isArray(events) && events.length > 0 ? events : ['*'],
      tenantId: tenantId || '*',
      enabled: enabled !== false,
      secret,
      previousSecret: null,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };
    this.webhooks.set(id, record);
    this.appendAudit({ actor, action: 'webhook.created', resourceType: 'webhook', resourceId: id, details: { url: record.url, events: record.events } });
    return record;
  }

  rotateWebhookSecret(id, actor = 'system') {
    const wh = this.webhooks.get(id);
    if (!wh) return null;
    wh.previousSecret = wh.secret;
    wh.secret = generateToken('rs_whsec_');
    wh.updatedAt = new Date().toISOString();
    this.appendAudit({ actor, action: 'webhook.secret_rotated', resourceType: 'webhook', resourceId: id });
    return wh;
  }

  deleteWebhook(id, actor = 'system') {
    if (!this.webhooks.has(id)) return false;
    this.webhooks.delete(id);
    this.appendAudit({ actor, action: 'webhook.deleted', resourceType: 'webhook', resourceId: id });
    return true;
  }

  recordWebhookDelivery(delivery) {
    this.webhookDeliveries.push(delivery);
    if (this.webhookDeliveries.length > 300) {
      this.webhookDeliveries = this.webhookDeliveries.slice(-300);
    }
    this.scheduleSave();
  }

  // ---- Overview KPIs ----

  getOverviewStats() {
    let totalAvailMicro = 0;
    let totalReservedMicro = 0;
    let totalConsumedMicro = 0;
    let totalGrantedMicro = 0;

    for (const w of this.walletEngine.wallets.values()) {
      totalAvailMicro += w.availableMicro;
      totalReservedMicro += w.reservedMicro;
      totalConsumedMicro += w.lifetimeConsumedMicro;
      totalGrantedMicro += w.lifetimeGrantedMicro;
    }

    const totalChecks = this.decisionCounters.allowed + this.decisionCounters.blocked;
    const blockRatePct = totalChecks > 0 ? Number(((this.decisionCounters.blocked / totalChecks) * 100).toFixed(2)) : 0;
    const usage = this.meteringEngine.aggregateUsage();
    const ledgerIntegrity = this.walletEngine.verifyIntegrity();

    let whDelivered = 0;
    let whFailed = 0;
    let whBlockedSsrf = 0;
    for (const d of this.webhookDeliveries) {
      if (d.status === 'delivered') whDelivered += 1;
      else if (d.status === 'blocked_ssrf') whBlockedSsrf += 1;
      else whFailed += 1;
    }

    return {
      counts: {
        plans: this.plans.size,
        tenants: this.tenants.size,
        policies: this.policies.size,
        tokens: [...this.tokens.values()].filter((t) => !t.revokedAt).length,
        webhooks: this.webhooks.size,
        usageEvents: this.meteringEngine.events.length,
        ledgerEntries: this.walletEngine.entries.length
      },
      decisions: {
        allowed: this.decisionCounters.allowed,
        blocked: this.decisionCounters.blocked,
        total: totalChecks,
        blockRatePct
      },
      credits: {
        totalAvailable: fromMicro(totalAvailMicro),
        totalReserved: fromMicro(totalReservedMicro),
        totalConsumed: fromMicro(totalConsumedMicro),
        totalGranted: fromMicro(totalGrantedMicro)
      },
      ledgerIntegrity: {
        valid: ledgerIntegrity.valid,
        entryCount: ledgerIntegrity.entryCount,
        headHash: ledgerIntegrity.headHash,
        trialBalanceNetMicro: ledgerIntegrity.trialBalanceNetMicro
      },
      webhooks: {
        delivered: whDelivered,
        failed: whFailed,
        blockedSsrf: whBlockedSsrf
      },
      usageByMetric: usage.byMetric,
      recentDecisions: this.decisionHistory.slice(-20).reverse()
    };
  }
}
