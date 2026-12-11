import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { appendAuditEntry, verifyAuditChain } from './audit-chain.js';
import { generateRandomToken, sha256Hex } from './security.js';
import { createSeedState } from './seed.js';

function deepClone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

function defaultEnvConfig(offVariation) {
  return {
    enabled: false,
    killSwitchActive: false,
    killSwitchReason: '',
    offVariation,
    trackEvents: false,
    prerequisites: [],
    targets: [],
    rules: [],
    fallthrough: { variationKey: offVariation }
  };
}

/**
 * Atomic JSON file-backed persistent store for FlagForge.
 * Uses write-temp-then-rename so state files are never half-written on crash.
 */
export class FlagForgeStore {
  constructor({ dataFile = null, seedDemo = true } = {}) {
    this.dataFile = dataFile;
    this.state = null;
    this.snapshotRevision = 1;
    this.load(seedDemo);
  }

  load(seedDemo = true) {
    if (this.dataFile && fs.existsSync(this.dataFile)) {
      const raw = fs.readFileSync(this.dataFile, 'utf8');
      this.state = JSON.parse(raw);
      this.snapshotRevision = Number(this.state.snapshotRevision) || 1;
      return;
    }
    this.state = seedDemo
      ? createSeedState()
      : {
          version: 1,
          environments: [
            { key: 'production', name: 'Production', color: '#ef4444', globalKillSwitch: false, createdAt: new Date().toISOString() },
            { key: 'staging', name: 'Staging', color: '#f59e0b', globalKillSwitch: false, createdAt: new Date().toISOString() },
            { key: 'development', name: 'Development', color: '#10b981', globalKillSwitch: false, createdAt: new Date().toISOString() }
          ],
          flags: [],
          segments: [],
          experiments: [],
          exposures: [],
          conversions: [],
          sdkKeys: [],
          webhooks: [],
          webhookDeliveries: [],
          evaluationCounts: {},
          totalEvaluations: 0,
          auditChain: []
        };
    this.state.snapshotRevision = this.snapshotRevision;
    this.persist();
  }

  persist() {
    if (!this.dataFile) return;
    const dir = path.dirname(this.dataFile);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    this.state.snapshotRevision = this.snapshotRevision;
    const tmp = `${this.dataFile}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmp, this.dataFile);
  }

  bumpRevision() {
    this.snapshotRevision += 1;
    return this.snapshotRevision;
  }

  audit(entry) {
    const rec = appendAuditEntry(this.state.auditChain, entry);
    return rec;
  }

  // --- Environments ---
  listEnvironments() {
    return this.state.environments;
  }

  getEnvironment(key) {
    return this.state.environments.find((e) => e.key === key) || null;
  }

  createEnvironment({ key, name, color = '#6366f1' }, actor = 'admin') {
    const cleanKey = String(key || '')
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_-]/g, '');
    if (!cleanKey) throw new Error('Valid environment key is required');
    if (this.getEnvironment(cleanKey)) throw new Error(`Environment "${cleanKey}" already exists`);

    const envObj = {
      key: cleanKey,
      name: String(name || cleanKey).trim(),
      color,
      globalKillSwitch: false,
      createdAt: new Date().toISOString()
    };
    this.state.environments.push(envObj);
    // Backfill default config onto existing flags
    for (const flag of this.state.flags) {
      if (!flag.environments[cleanKey]) {
        flag.environments[cleanKey] = defaultEnvConfig(flag.offVariation);
      }
    }
    this.bumpRevision();
    this.audit({ actor, action: 'environment.created', resourceType: 'environment', resourceId: cleanKey, environment: cleanKey });
    this.persist();
    return envObj;
  }

  setGlobalKillSwitch(envKey, { active, reason = '' }, actor = 'admin') {
    const env = this.getEnvironment(envKey);
    if (!env) throw new Error(`Environment "${envKey}" not found`);
    env.globalKillSwitch = Boolean(active);
    env.globalKillSwitchReason = active ? String(reason || 'Global emergency kill-switch engaged') : '';
    env.updatedAt = new Date().toISOString();
    this.bumpRevision();
    this.audit({
      actor,
      action: active ? 'environment.killswitch.engaged' : 'environment.killswitch.cleared',
      resourceType: 'environment',
      resourceId: envKey,
      environment: envKey,
      details: { active: env.globalKillSwitch, reason: env.globalKillSwitchReason }
    });
    this.persist();
    return env;
  }

  // --- Flags ---
  listFlags({ search = '', tag = '' } = {}) {
    let list = this.state.flags;
    if (search) {
      const q = search.toLowerCase();
      list = list.filter(
        (f) => f.key.toLowerCase().includes(q) || (f.name || '').toLowerCase().includes(q) || (f.description || '').toLowerCase().includes(q)
      );
    }
    if (tag) {
      const t = tag.toLowerCase();
      list = list.filter((f) => Array.isArray(f.tags) && f.tags.some((x) => x.toLowerCase() === t));
    }
    return list;
  }

  getFlag(key) {
    return this.state.flags.find((f) => f.key === key) || null;
  }

  createFlag(input, actor = 'admin') {
    const cleanKey = String(input.key || '')
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9._-]/g, '');
    if (!cleanKey) throw new Error('Valid flag key is required');
    if (this.getFlag(cleanKey)) throw new Error(`Flag "${cleanKey}" already exists`);

    const type = ['boolean', 'string', 'number', 'json'].includes(input.type) ? input.type : 'boolean';
    const variations =
      Array.isArray(input.variations) && input.variations.length >= 2
        ? input.variations
        : type === 'boolean'
          ? [
              { key: 'on', name: 'Enabled', value: true },
              { key: 'off', name: 'Disabled', value: false }
            ]
          : [
              { key: 'control', name: 'Control', value: type === 'number' ? 0 : type === 'json' ? {} : 'control' },
              { key: 'treatment', name: 'Treatment', value: type === 'number' ? 1 : type === 'json' ? { enabled: true } : 'treatment' }
            ];

    const offVariation = input.offVariation && variations.some((v) => v.key === input.offVariation)
      ? input.offVariation
      : variations[variations.length - 1].key;

    const environments = {};
    for (const env of this.state.environments) {
      const provided = input.environments?.[env.key] || {};
      environments[env.key] = {
        ...defaultEnvConfig(offVariation),
        ...provided,
        offVariation: provided.offVariation || offVariation,
        fallthrough: provided.fallthrough || { variationKey: variations[0].key }
      };
    }

    const now = new Date().toISOString();
    const flag = {
      key: cleanKey,
      name: String(input.name || cleanKey).trim(),
      description: String(input.description || '').trim(),
      type,
      tags: Array.isArray(input.tags) ? input.tags.map((t) => String(t).trim()).filter(Boolean) : [],
      temporary: input.temporary !== false,
      clientSideAvailable: Boolean(input.clientSideAvailable),
      salt: String(input.salt || `ff-${crypto.randomBytes(4).toString('hex')}`),
      offVariation,
      variations,
      version: 1,
      revisions: [],
      environments,
      createdAt: now,
      updatedAt: now
    };

    this.state.flags.push(flag);
    this.bumpRevision();
    this.audit({
      actor,
      action: 'flag.created',
      resourceType: 'flag',
      resourceId: cleanKey,
      details: { type, clientSideAvailable: flag.clientSideAvailable }
    });
    this.persist();
    return flag;
  }

  _saveFlagRevision(flag, actor, comment = '') {
    if (!Array.isArray(flag.revisions)) flag.revisions = [];
    const snapshot = {
      version: flag.version,
      savedAt: new Date().toISOString(),
      savedBy: actor,
      comment,
      name: flag.name,
      description: flag.description,
      tags: deepClone(flag.tags || []),
      clientSideAvailable: flag.clientSideAvailable,
      temporary: flag.temporary,
      offVariation: flag.offVariation,
      variations: deepClone(flag.variations),
      environments: deepClone(flag.environments)
    };
    flag.revisions.push(snapshot);
    if (flag.revisions.length > 25) {
      flag.revisions = flag.revisions.slice(-25);
    }
    flag.version = (flag.version || 1) + 1;
    flag.updatedAt = new Date().toISOString();
  }

  updateFlag(key, patch, actor = 'admin') {
    const flag = this.getFlag(key);
    if (!flag) throw new Error(`Flag "${key}" not found`);

    this._saveFlagRevision(flag, actor, patch.comment || 'Flag updated');

    if (patch.name !== undefined) flag.name = String(patch.name).trim();
    if (patch.description !== undefined) flag.description = String(patch.description).trim();
    if (Array.isArray(patch.tags)) flag.tags = patch.tags.map((t) => String(t).trim()).filter(Boolean);
    if (patch.temporary !== undefined) flag.temporary = Boolean(patch.temporary);
    if (patch.clientSideAvailable !== undefined) flag.clientSideAvailable = Boolean(patch.clientSideAvailable);
    if (Array.isArray(patch.variations) && patch.variations.length >= 2) flag.variations = patch.variations;
    if (patch.offVariation !== undefined) flag.offVariation = String(patch.offVariation);
    if (patch.salt !== undefined) flag.salt = String(patch.salt);
    if (patch.environments && typeof patch.environments === 'object') {
      for (const [envKey, cfg] of Object.entries(patch.environments)) {
        if (!flag.environments[envKey]) flag.environments[envKey] = defaultEnvConfig(flag.offVariation);
        flag.environments[envKey] = { ...flag.environments[envKey], ...cfg };
      }
    }

    this.bumpRevision();
    this.audit({
      actor,
      action: 'flag.updated',
      resourceType: 'flag',
      resourceId: key,
      details: { version: flag.version, comment: patch.comment || '' }
    });
    this.persist();
    return flag;
  }

  updateFlagEnvironment(key, envKey, envPatch, actor = 'admin') {
    const flag = this.getFlag(key);
    if (!flag) throw new Error(`Flag "${key}" not found`);
    if (!this.getEnvironment(envKey)) throw new Error(`Environment "${envKey}" not found`);

    this._saveFlagRevision(flag, actor, envPatch.comment || `Updated ${envKey} targeting`);
    const current = flag.environments[envKey] || defaultEnvConfig(flag.offVariation);
    const next = { ...current };
    const allowedFields = [
      'enabled',
      'killSwitchActive',
      'killSwitchReason',
      'offVariation',
      'trackEvents',
      'prerequisites',
      'targets',
      'rules',
      'fallthrough',
      'schedule'
    ];
    for (const field of allowedFields) {
      if (envPatch[field] !== undefined) next[field] = envPatch[field];
    }
    flag.environments[envKey] = next;

    this.bumpRevision();
    this.audit({
      actor,
      action: 'flag.environment.updated',
      resourceType: 'flag',
      resourceId: key,
      environment: envKey,
      details: { version: flag.version, enabled: next.enabled, rulesCount: (next.rules || []).length }
    });
    this.persist();
    return flag;
  }

  toggleFlag(key, envKey, enabled, actor = 'admin') {
    const flag = this.getFlag(key);
    if (!flag) throw new Error(`Flag "${key}" not found`);
    if (!this.getEnvironment(envKey)) throw new Error(`Environment "${envKey}" not found`);

    this._saveFlagRevision(flag, actor, `Toggled ${envKey} -> ${enabled ? 'ON' : 'OFF'}`);
    if (!flag.environments[envKey]) flag.environments[envKey] = defaultEnvConfig(flag.offVariation);
    flag.environments[envKey].enabled = Boolean(enabled);

    this.bumpRevision();
    this.audit({
      actor,
      action: enabled ? 'flag.enabled' : 'flag.disabled',
      resourceType: 'flag',
      resourceId: key,
      environment: envKey,
      details: { version: flag.version, enabled: Boolean(enabled) }
    });
    this.persist();
    return flag;
  }

  setFlagKillSwitch(key, envKey, { active, reason = '' }, actor = 'admin') {
    const flag = this.getFlag(key);
    if (!flag) throw new Error(`Flag "${key}" not found`);
    if (!this.getEnvironment(envKey)) throw new Error(`Environment "${envKey}" not found`);

    this._saveFlagRevision(flag, actor, active ? `Kill-switch engaged: ${reason}` : 'Kill-switch cleared');
    if (!flag.environments[envKey]) flag.environments[envKey] = defaultEnvConfig(flag.offVariation);
    flag.environments[envKey].killSwitchActive = Boolean(active);
    flag.environments[envKey].killSwitchReason = active ? String(reason || 'Canary kill-switch triggered') : '';

    this.bumpRevision();
    this.audit({
      actor,
      action: active ? 'flag.killswitch.engaged' : 'flag.killswitch.cleared',
      resourceType: 'flag',
      resourceId: key,
      environment: envKey,
      details: { version: flag.version, active: Boolean(active), reason: flag.environments[envKey].killSwitchReason }
    });
    this.persist();
    return flag;
  }

  rollbackFlag(key, targetVersion, actor = 'admin') {
    const flag = this.getFlag(key);
    if (!flag) throw new Error(`Flag "${key}" not found`);
    const rev = (flag.revisions || []).find((r) => Number(r.version) === Number(targetVersion));
    if (!rev) throw new Error(`Revision v${targetVersion} not found for flag "${key}"`);

    this._saveFlagRevision(flag, actor, `Rollback to v${targetVersion}`);
    flag.name = rev.name;
    flag.description = rev.description;
    flag.tags = deepClone(rev.tags);
    flag.clientSideAvailable = rev.clientSideAvailable;
    flag.temporary = rev.temporary;
    flag.offVariation = rev.offVariation;
    flag.variations = deepClone(rev.variations);
    flag.environments = deepClone(rev.environments);

    this.bumpRevision();
    this.audit({
      actor,
      action: 'flag.rolled_back',
      resourceType: 'flag',
      resourceId: key,
      details: { restoredVersion: targetVersion, newVersion: flag.version }
    });
    this.persist();
    return flag;
  }

  deleteFlag(key, actor = 'admin') {
    const idx = this.state.flags.findIndex((f) => f.key === key);
    if (idx === -1) throw new Error(`Flag "${key}" not found`);
    const [removed] = this.state.flags.splice(idx, 1);
    this.bumpRevision();
    this.audit({ actor, action: 'flag.deleted', resourceType: 'flag', resourceId: key });
    this.persist();
    return removed;
  }

  // --- Segments ---
  listSegments() {
    return this.state.segments;
  }

  getSegment(key) {
    return this.state.segments.find((s) => s.key === key) || null;
  }

  createSegment(input, actor = 'admin') {
    const cleanKey = String(input.key || '')
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9._-]/g, '');
    if (!cleanKey) throw new Error('Valid segment key is required');
    if (this.getSegment(cleanKey)) throw new Error(`Segment "${cleanKey}" already exists`);
    const now = new Date().toISOString();
    const seg = {
      key: cleanKey,
      name: String(input.name || cleanKey).trim(),
      description: String(input.description || '').trim(),
      salt: String(input.salt || `seg-${crypto.randomBytes(4).toString('hex')}`),
      includedKeys: Array.isArray(input.includedKeys) ? input.includedKeys.map(String) : [],
      excludedKeys: Array.isArray(input.excludedKeys) ? input.excludedKeys.map(String) : [],
      rules: Array.isArray(input.rules) ? input.rules : [],
      createdAt: now,
      updatedAt: now
    };
    this.state.segments.push(seg);
    this.bumpRevision();
    this.audit({ actor, action: 'segment.created', resourceType: 'segment', resourceId: cleanKey });
    this.persist();
    return seg;
  }

  updateSegment(key, patch, actor = 'admin') {
    const seg = this.getSegment(key);
    if (!seg) throw new Error(`Segment "${key}" not found`);
    if (patch.name !== undefined) seg.name = String(patch.name).trim();
    if (patch.description !== undefined) seg.description = String(patch.description).trim();
    if (Array.isArray(patch.includedKeys)) seg.includedKeys = patch.includedKeys.map(String);
    if (Array.isArray(patch.excludedKeys)) seg.excludedKeys = patch.excludedKeys.map(String);
    if (Array.isArray(patch.rules)) seg.rules = patch.rules;
    seg.updatedAt = new Date().toISOString();
    this.bumpRevision();
    this.audit({ actor, action: 'segment.updated', resourceType: 'segment', resourceId: key });
    this.persist();
    return seg;
  }

  deleteSegment(key, actor = 'admin') {
    const idx = this.state.segments.findIndex((s) => s.key === key);
    if (idx === -1) throw new Error(`Segment "${key}" not found`);
    const [removed] = this.state.segments.splice(idx, 1);
    this.bumpRevision();
    this.audit({ actor, action: 'segment.deleted', resourceType: 'segment', resourceId: key });
    this.persist();
    return removed;
  }

  // --- Experiments & Events ---
  listExperiments() {
    return this.state.experiments;
  }

  getExperiment(id) {
    return this.state.experiments.find((e) => e.id === id) || null;
  }

  createExperiment(input, actor = 'admin') {
    const flag = this.getFlag(input.flagKey);
    if (!flag) throw new Error(`Flag "${input.flagKey}" not found`);
    const env = input.environment || 'production';
    if (!this.getEnvironment(env)) throw new Error(`Environment "${env}" not found`);

    const variations = Array.isArray(input.variations) && input.variations.length >= 2
      ? input.variations
      : flag.variations.map((v) => v.key);
    const controlVariation = input.controlVariation || variations[0];
    const expectedWeights = input.expectedWeights || Object.fromEntries(variations.map((v) => [v, Math.floor(10000 / variations.length)]));

    const now = new Date().toISOString();
    const exp = {
      id: `exp_${crypto.randomBytes(6).toString('hex')}`,
      name: String(input.name || `${flag.name} Experiment`).trim(),
      flagKey: flag.key,
      environment: env,
      metricKey: String(input.metricKey || 'conversion').trim(),
      controlVariation,
      variations,
      expectedWeights,
      confidenceLevel: Number(input.confidenceLevel) || 0.95,
      minSampleSize: Number(input.minSampleSize) || 30,
      status: 'RUNNING',
      winnerVariation: null,
      createdAt: now,
      updatedAt: now
    };
    this.state.experiments.push(exp);
    this.audit({
      actor,
      action: 'experiment.created',
      resourceType: 'experiment',
      resourceId: exp.id,
      environment: env,
      details: { flagKey: flag.key, metricKey: exp.metricKey }
    });
    this.persist();
    return exp;
  }

  updateExperiment(id, patch, actor = 'admin') {
    const exp = this.getExperiment(id);
    if (!exp) throw new Error(`Experiment "${id}" not found`);
    if (patch.status && ['RUNNING', 'PAUSED', 'CONCLUDED'].includes(patch.status)) exp.status = patch.status;
    if (patch.name !== undefined) exp.name = String(patch.name).trim();
    if (patch.confidenceLevel !== undefined) exp.confidenceLevel = Number(patch.confidenceLevel);
    if (patch.minSampleSize !== undefined) exp.minSampleSize = Number(patch.minSampleSize);
    exp.updatedAt = new Date().toISOString();
    this.audit({ actor, action: 'experiment.updated', resourceType: 'experiment', resourceId: id, details: { status: exp.status } });
    this.persist();
    return exp;
  }

  promoteExperimentWinner(id, winnerVariationKey, actor = 'admin') {
    const exp = this.getExperiment(id);
    if (!exp) throw new Error(`Experiment "${id}" not found`);
    const flag = this.getFlag(exp.flagKey);
    if (!flag) throw new Error(`Flag "${exp.flagKey}" not found`);
    if (!flag.variations.some((v) => v.key === winnerVariationKey)) {
      throw new Error(`Variation "${winnerVariationKey}" does not exist on flag "${flag.key}"`);
    }

    // Update target flag fallthrough to 100% winner variation
    this._saveFlagRevision(flag, actor, `Promoted experiment ${exp.id} winner: ${winnerVariationKey}`);
    const envCfg = flag.environments[exp.environment];
    envCfg.enabled = true;
    envCfg.killSwitchActive = false;
    envCfg.fallthrough = { variationKey: winnerVariationKey };

    exp.status = 'CONCLUDED';
    exp.winnerVariation = winnerVariationKey;
    exp.concludedAt = new Date().toISOString();
    exp.updatedAt = exp.concludedAt;

    this.bumpRevision();
    this.audit({
      actor,
      action: 'experiment.winner.promoted',
      resourceType: 'experiment',
      resourceId: exp.id,
      environment: exp.environment,
      details: { flagKey: flag.key, winnerVariation: winnerVariationKey }
    });
    this.persist();
    return { experiment: exp, flag };
  }

  recordExposure({ experimentId = null, flagKey, environment = 'production', contextKey, variationKey, timestamp = null }) {
    if (!contextKey || !variationKey) throw new Error('contextKey and variationKey are required');
    let expIds = [];
    if (experimentId) {
      expIds = [experimentId];
    } else if (flagKey) {
      expIds = this.state.experiments
        .filter((e) => e.flagKey === flagKey && e.environment === environment && e.status === 'RUNNING')
        .map((e) => e.id);
    }
    const ts = timestamp || new Date().toISOString();
    const added = [];
    for (const eid of expIds) {
      const rec = { experimentId: eid, flagKey: flagKey || '', environment, contextKey: String(contextKey), variationKey: String(variationKey), timestamp: ts };
      this.state.exposures.push(rec);
      added.push(rec);
    }
    if (added.length > 0) this.persist();
    return added;
  }

  recordConversion({ experimentId = null, flagKey = '', environment = 'production', contextKey, variationKey = null, metricKey, value = 1, timestamp = null }) {
    if (!contextKey) throw new Error('contextKey is required');
    let expIds = [];
    if (experimentId) {
      expIds = [experimentId];
    } else {
      expIds = this.state.experiments
        .filter((e) => e.status === 'RUNNING' && (!metricKey || e.metricKey === metricKey) && (!flagKey || e.flagKey === flagKey) && e.environment === environment)
        .map((e) => e.id);
    }
    const ts = timestamp || new Date().toISOString();
    const added = [];
    for (const eid of expIds) {
      const rec = {
        experimentId: eid,
        flagKey,
        environment,
        contextKey: String(contextKey),
        variationKey: variationKey ? String(variationKey) : null,
        metricKey: String(metricKey || ''),
        value: Number(value) || 0,
        timestamp: ts
      };
      this.state.conversions.push(rec);
      added.push(rec);
    }
    if (added.length > 0) this.persist();
    return added;
  }

  getExperimentExposures(experimentId) {
    return this.state.exposures.filter((e) => e.experimentId === experimentId);
  }

  getExperimentConversions(experimentId) {
    return this.state.conversions.filter((c) => c.experimentId === experimentId);
  }

  // --- Evaluation Metrics ---
  recordEvaluation(environment, flagKey) {
    const k = `${environment}:${flagKey}`;
    this.state.evaluationCounts[k] = (this.state.evaluationCounts[k] || 0) + 1;
    this.state.totalEvaluations = (this.state.totalEvaluations || 0) + 1;
  }

  getEvaluationCounts() {
    return this.state.evaluationCounts || {};
  }

  getTotalEvaluations() {
    return this.state.totalEvaluations || 0;
  }

  // --- SDK Keys ---
  listSdkKeys() {
    return this.state.sdkKeys;
  }

  findSdkKeyByHash(hash) {
    return this.state.sdkKeys.find((k) => k.keyHash === hash) || null;
  }

  recordSdkKeyUsage(id) {
    const key = this.state.sdkKeys.find((k) => k.id === id);
    if (key) {
      key.lastUsedAt = new Date().toISOString();
      key.usageCount = (key.usageCount || 0) + 1;
    }
  }

  createSdkKey({ name, type = 'server', environment = 'production', expiresAt = null }, actor = 'admin') {
    if (!this.getEnvironment(environment) && environment !== '*') {
      throw new Error(`Environment "${environment}" not found`);
    }
    const cleanType = type === 'client' ? 'client' : 'server';
    const prefixBase = cleanType === 'client' ? 'ff_pub_' : 'ff_sdk_';
    const plaintextKey = generateRandomToken(prefixBase, 20);
    const record = {
      id: `key_${crypto.randomBytes(6).toString('hex')}`,
      name: String(name || `${environment} ${cleanType} key`).trim(),
      type: cleanType,
      environment,
      prefix: plaintextKey.slice(0, 14),
      keyHash: sha256Hex(plaintextKey),
      createdAt: new Date().toISOString(),
      expiresAt,
      lastUsedAt: null,
      usageCount: 0,
      revokedAt: null
    };
    this.state.sdkKeys.push(record);
    this.audit({
      actor,
      action: 'sdk_key.created',
      resourceType: 'sdk_key',
      resourceId: record.id,
      environment,
      details: { name: record.name, type: cleanType, prefix: record.prefix }
    });
    this.persist();
    const { keyHash, ...safe } = record;
    return { ...safe, plaintextKey };
  }

  revokeSdkKey(id, actor = 'admin') {
    const key = this.state.sdkKeys.find((k) => k.id === id);
    if (!key) throw new Error(`SDK key "${id}" not found`);
    key.revokedAt = new Date().toISOString();
    this.audit({ actor, action: 'sdk_key.revoked', resourceType: 'sdk_key', resourceId: id, environment: key.environment });
    this.persist();
    const { keyHash, ...safe } = key;
    return safe;
  }

  // --- Webhooks ---
  listWebhooks() {
    return this.state.webhooks;
  }

  getWebhook(id) {
    return this.state.webhooks.find((w) => w.id === id) || null;
  }

  createWebhook({ name, url, events = ['*'], secret = null }, actor = 'admin') {
    const hook = {
      id: `wh_${crypto.randomBytes(6).toString('hex')}`,
      name: String(name || 'Webhook').trim(),
      url: String(url).trim(),
      events: Array.isArray(events) && events.length > 0 ? events : ['*'],
      secret: secret || generateRandomToken('whsec_', 16),
      enabled: true,
      createdAt: new Date().toISOString()
    };
    this.state.webhooks.push(hook);
    this.audit({ actor, action: 'webhook.created', resourceType: 'webhook', resourceId: hook.id, details: { url: hook.url, events: hook.events } });
    this.persist();
    return hook;
  }

  deleteWebhook(id, actor = 'admin') {
    const idx = this.state.webhooks.findIndex((w) => w.id === id);
    if (idx === -1) throw new Error(`Webhook "${id}" not found`);
    const [removed] = this.state.webhooks.splice(idx, 1);
    this.audit({ actor, action: 'webhook.deleted', resourceType: 'webhook', resourceId: id });
    this.persist();
    return removed;
  }

  recordWebhookDelivery(delivery) {
    this.state.webhookDeliveries.push(delivery);
    if (this.state.webhookDeliveries.length > 200) {
      this.state.webhookDeliveries = this.state.webhookDeliveries.slice(-200);
    }
    this.persist();
  }

  listWebhookDeliveries(limit = 50) {
    return this.state.webhookDeliveries.slice(-limit).reverse();
  }

  // --- Snapshot Builder ---
  buildSnapshot({ environment = 'production', clientSideOnly = false } = {}) {
    const envMeta = this.getEnvironment(environment);
    const flags = this.state.flags
      .filter((f) => (!clientSideOnly ? true : Boolean(f.clientSideAvailable)))
      .map((f) => ({
        key: f.key,
        name: f.name,
        type: f.type,
        salt: f.salt,
        offVariation: f.offVariation,
        variations: f.variations,
        version: f.version,
        clientSideAvailable: f.clientSideAvailable,
        environments: {
          [environment]: f.environments?.[environment] || defaultEnvConfig(f.offVariation)
        }
      }));

    return {
      revision: this.snapshotRevision,
      environment,
      globalKillSwitch: Boolean(envMeta?.globalKillSwitch),
      clientSideOnly,
      generatedAt: new Date().toISOString(),
      flags,
      segments: clientSideOnly ? [] : this.state.segments
    };
  }

  // --- Audit ---
  getAuditChain() {
    return this.state.auditChain;
  }

  verifyAudit() {
    return verifyAuditChain(this.state.auditChain);
  }
}
