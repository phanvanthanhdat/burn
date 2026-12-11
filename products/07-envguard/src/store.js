import fs from 'node:fs';
import path from 'node:path';
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  buildSecretAad,
  decryptWithPassphrase,
  deriveMasterKey,
  encryptWithPassphrase,
  generateRawKeyHex,
  generateWrappedProjectDek,
  keyFingerprint,
  mintServiceToken,
  randomId,
  rewrapProjectDek,
  secretValueFingerprint,
  unwrapProjectDek
} from './crypto-engine.js';
import { appendAuditEntry, verifyAuditChain } from './audit-chain.js';
import {
  computeEnvironmentDiff,
  parseDotenv,
  resolveInterpolations,
  scanSecrets,
  serializeEnv,
  validateAgainstSchema
} from './env-parser.js';

const KEY_REGEX = /^[A-Za-z_][A-Za-z0-9_]*$/;
const ENV_REGEX = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const SLUG_REGEX = /^[a-z0-9][a-z0-9-]{1,48}$/;

function slugify(input) {
  return String(input || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
}

function buildShareAad(shareId, kekVersion) {
  return `envguard:share:id=${shareId}:kek=${kekVersion}`;
}

export class EnvGuardStore {
  constructor({ dataFile = null, masterKey = null, persist = true } = {}) {
    this.dataFile = dataFile;
    this.persist = persist && Boolean(dataFile);
    this.masterKeyMaterial = masterKey || process.env.ENVGUARD_MASTER_KEY || null;
    this.kekBuffer = null;
    this.state = null;
    this._init();
  }

  _init() {
    if (this.persist && fs.existsSync(this.dataFile)) {
      const raw = JSON.parse(fs.readFileSync(this.dataFile, 'utf8'));
      if (!this.masterKeyMaterial) {
        if (raw.keyring && raw.keyring.localDemoMasterKey) {
          this.masterKeyMaterial = raw.keyring.localDemoMasterKey;
        } else {
          throw new Error('ENVGUARD_MASTER_KEY is required to unlock existing vault store.');
        }
      }
      this.kekBuffer = deriveMasterKey(this.masterKeyMaterial);
      this.state = raw;
      return;
    }

    const isGeneratedLocal = !this.masterKeyMaterial;
    if (isGeneratedLocal) {
      this.masterKeyMaterial = generateRawKeyHex();
    }
    this.kekBuffer = deriveMasterKey(this.masterKeyMaterial);
    const now = new Date().toISOString();
    const fp = keyFingerprint(this.kekBuffer);

    this.state = {
      schemaVersion: 1,
      createdAt: now,
      updatedAt: now,
      keyring: {
        activeKekVersion: 1,
        fingerprint: fp,
        rotatedAt: now,
        localDemoMasterKey: isGeneratedLocal ? this.masterKeyMaterial : undefined,
        history: [{ version: 1, fingerprint: fp, rotatedAt: now }]
      },
      projects: [],
      tokens: [],
      shares: [],
      webhooks: [],
      webhookDeliveries: [],
      auditLog: []
    };

    if (this.persist) {
      this.save();
    }
  }

  isEmpty() {
    return this.state.projects.length === 0;
  }

  save() {
    this.state.updatedAt = new Date().toISOString();
    if (!this.persist || !this.dataFile) return;
    const dir = path.dirname(this.dataFile);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = `${this.dataFile}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmp, this.dataFile);
  }

  recordAudit(entry) {
    const rec = appendAuditEntry(this.state.auditLog, entry);
    this.save();
    return rec;
  }

  verifyAudit() {
    return verifyAuditChain(this.state.auditLog);
  }

  getKeyringSummary() {
    return {
      activeKekVersion: this.state.keyring.activeKekVersion,
      fingerprint: this.state.keyring.fingerprint,
      rotatedAt: this.state.keyring.rotatedAt,
      historyCount: this.state.keyring.history.length,
      history: this.state.keyring.history,
      externalMasterKey: !this.state.keyring.localDemoMasterKey
    };
  }

  rotateMasterKey(newMasterKeyMaterial, actor = 'admin', ip = null) {
    const nextMaterial = (newMasterKeyMaterial && String(newMasterKeyMaterial).trim())
      ? String(newMasterKeyMaterial).trim()
      : generateRawKeyHex();
    const oldKek = this.kekBuffer;
    const newKek = deriveMasterKey(nextMaterial);
    const nextVersion = this.state.keyring.activeKekVersion + 1;
    const now = new Date().toISOString();

    // 1. Re-wrap every project DEK (envelope rotation — zero secret re-encryption needed)
    let rewrappedProjects = 0;
    for (const proj of this.state.projects) {
      proj.dek = rewrapProjectDek(oldKek, newKek, nextVersion, proj.id, proj.dek);
      proj.updatedAt = now;
      rewrappedProjects += 1;
    }

    // 2. Re-encrypt active unburned ephemeral shares under the new KEK
    let rewrappedShares = 0;
    for (const share of this.state.shares) {
      if (!share.burnedAt && share.encryptedPayload) {
        const oldAad = buildShareAad(share.id, share.kekVersion || this.state.keyring.activeKekVersion);
        const plainBlob = aesGcmDecrypt(oldKek, share.encryptedPayload, oldAad);
        const newAad = buildShareAad(share.id, nextVersion);
        share.encryptedPayload = aesGcmEncrypt(newKek, plainBlob, newAad);
        share.kekVersion = nextVersion;
        rewrappedShares += 1;
      }
    }

    this.kekBuffer = newKek;
    this.masterKeyMaterial = nextMaterial;
    const fp = keyFingerprint(newKek);

    this.state.keyring.activeKekVersion = nextVersion;
    this.state.keyring.fingerprint = fp;
    this.state.keyring.rotatedAt = now;
    if (this.state.keyring.localDemoMasterKey) {
      this.state.keyring.localDemoMasterKey = nextMaterial;
    }
    this.state.keyring.history.push({ version: nextVersion, fingerprint: fp, rotatedAt: now });

    this.recordAudit({
      actor,
      action: 'keyring.rotated',
      resourceType: 'keyring',
      resourceId: `kek-v${nextVersion}`,
      ip,
      details: {
        activeKekVersion: nextVersion,
        fingerprint: fp,
        rewrappedProjects,
        rewrappedShares
      }
    });

    return {
      activeKekVersion: nextVersion,
      fingerprint: fp,
      rewrappedProjects,
      rewrappedShares,
      rotatedAt: now
    };
  }

  // ---- PROJECTS ----

  _findProject(idOrSlug) {
    const key = String(idOrSlug || '').trim();
    const proj = this.state.projects.find((p) => p.id === key || p.slug === key);
    if (!proj) {
      const err = new Error(`Project "${key}" not found`);
      err.status = 404;
      throw err;
    }
    return proj;
  }

  _unwrapDek(proj) {
    return unwrapProjectDek(this.kekBuffer, proj.id, proj.dek);
  }

  _summarizeProject(proj) {
    const envCounts = {};
    let totalSecrets = 0;
    for (const env of proj.environments) {
      const count = Object.keys(proj.secrets[env] || {}).length;
      envCounts[env] = count;
      totalSecrets += count;
    }
    return {
      id: proj.id,
      slug: proj.slug,
      name: proj.name,
      clientName: proj.clientName,
      description: proj.description,
      environments: proj.environments,
      envCounts,
      totalSecrets,
      schemaRuleCount: (proj.schema || []).length,
      snapshotCount: (proj.snapshots || []).length,
      dek: {
        dekVersion: proj.dek.dekVersion,
        kekVersion: proj.dek.kekVersion,
        fingerprint: proj.dek.fingerprint
      },
      createdAt: proj.createdAt,
      updatedAt: proj.updatedAt
    };
  }

  listProjects() {
    return this.state.projects.map((p) => this._summarizeProject(p));
  }

  getProject(idOrSlug) {
    const proj = this._findProject(idOrSlug);
    return {
      ...this._summarizeProject(proj),
      schema: proj.schema || [],
      snapshots: (proj.snapshots || []).map((s) => ({
        id: s.id,
        name: s.name,
        env: s.env,
        note: s.note,
        keyCount: Object.keys(s.entries || {}).length,
        createdAt: s.createdAt,
        createdBy: s.createdBy
      }))
    };
  }

  createProject({ name, slug, clientName = '', description = '', environments = ['development', 'staging', 'production'], schema = [] }, actor = 'admin', ip = null) {
    if (!name || !String(name).trim()) {
      const err = new Error('Project name is required');
      err.status = 400;
      throw err;
    }
    const cleanSlug = slugify(slug || name);
    if (!SLUG_REGEX.test(cleanSlug)) {
      const err = new Error('Project slug must be 2-49 lowercase alphanumeric/hyphen characters');
      err.status = 400;
      throw err;
    }
    if (this.state.projects.some((p) => p.slug === cleanSlug)) {
      const err = new Error(`Project slug "${cleanSlug}" already exists`);
      err.status = 409;
      throw err;
    }

    const cleanEnvs = Array.from(new Set((Array.isArray(environments) && environments.length ? environments : ['development', 'staging', 'production']).map((e) => String(e).trim().toLowerCase())));
    for (const env of cleanEnvs) {
      if (!ENV_REGEX.test(env)) {
        const err = new Error(`Invalid environment name "${env}"`);
        err.status = 400;
        throw err;
      }
    }

    const id = randomId('prj');
    const now = new Date().toISOString();
    const dek = generateWrappedProjectDek(this.kekBuffer, this.state.keyring.activeKekVersion, id, 1);
    const secrets = {};
    for (const env of cleanEnvs) secrets[env] = {};

    const proj = {
      id,
      slug: cleanSlug,
      name: String(name).trim(),
      clientName: String(clientName || '').trim(),
      description: String(description || '').trim(),
      environments: cleanEnvs,
      dek,
      schema: Array.isArray(schema) ? schema : [],
      secrets,
      snapshots: [],
      createdAt: now,
      updatedAt: now
    };

    this.state.projects.push(proj);
    this.recordAudit({
      actor,
      action: 'project.created',
      resourceType: 'project',
      resourceId: proj.id,
      projectId: proj.id,
      ip,
      details: { slug: proj.slug, environments: cleanEnvs, dekFingerprint: dek.fingerprint }
    });

    return this.getProject(proj.id);
  }

  deleteProject(idOrSlug, actor = 'admin', ip = null) {
    const proj = this._findProject(idOrSlug);
    this.state.projects = this.state.projects.filter((p) => p.id !== proj.id);
    this.recordAudit({
      actor,
      action: 'project.deleted',
      resourceType: 'project',
      resourceId: proj.id,
      projectId: proj.id,
      ip,
      details: { slug: proj.slug }
    });
    return { deleted: true, id: proj.id, slug: proj.slug };
  }

  addEnvironment(idOrSlug, envName, actor = 'admin', ip = null) {
    const proj = this._findProject(idOrSlug);
    const clean = String(envName || '').trim().toLowerCase();
    if (!ENV_REGEX.test(clean)) {
      const err = new Error(`Invalid environment name "${clean}"`);
      err.status = 400;
      throw err;
    }
    if (proj.environments.includes(clean)) {
      const err = new Error(`Environment "${clean}" already exists`);
      err.status = 409;
      throw err;
    }
    proj.environments.push(clean);
    proj.secrets[clean] = {};
    proj.updatedAt = new Date().toISOString();
    this.recordAudit({
      actor,
      action: 'environment.created',
      resourceType: 'environment',
      resourceId: `${proj.id}:${clean}`,
      projectId: proj.id,
      env: clean,
      ip,
      details: { env: clean }
    });
    return this.getProject(proj.id);
  }

  // ---- SECRETS ----

  _assertEnv(proj, envName) {
    const env = String(envName || '').trim().toLowerCase();
    if (!proj.environments.includes(env)) {
      const err = new Error(`Environment "${env}" does not exist in project "${proj.slug}"`);
      err.status = 404;
      throw err;
    }
    return env;
  }

  _computeRotationStatus(rec, nowMs = Date.now()) {
    const rotationDays = Number(rec.rotationDays || 0);
    if (!rotationDays || rotationDays <= 0) {
      return { status: 'NO_POLICY', ageDays: 0, daysRemaining: null };
    }
    const lastRotated = new Date(rec.lastRotatedAt || rec.updatedAt || rec.createdAt).getTime();
    const ageDays = Math.max(0, Math.floor((nowMs - lastRotated) / 86_400_000));
    const daysRemaining = rotationDays - ageDays;
    let status = 'OK';
    if (daysRemaining < 0) status = 'OVERDUE';
    else if (daysRemaining <= 14) status = 'DUE_SOON';
    return { status, ageDays, daysRemaining };
  }

  listSecrets(idOrSlug, envName, { reveal = false, actor = 'admin', ip = null } = {}) {
    const proj = this._findProject(idOrSlug);
    const env = this._assertEnv(proj, envName);
    const dek = this._unwrapDek(proj);
    const envMap = proj.secrets[env] || {};
    const items = [];

    for (const key of Object.keys(envMap).sort()) {
      const rec = envMap[key];
      const aad = buildSecretAad(proj.id, env, key, rec.version);
      const plaintext = aesGcmDecrypt(dek, rec.encrypted, aad);
      const rot = this._computeRotationStatus(rec);
      const masked = rec.isSecret
        ? (plaintext.length > 6 ? `${plaintext.slice(0, 2)}••••••${plaintext.slice(-2)}` : '••••••••')
        : plaintext;

      items.push({
        key,
        value: reveal ? plaintext : undefined,
        maskedValue: masked,
        isSecret: Boolean(rec.isSecret),
        version: rec.version,
        historyCount: (rec.history || []).length,
        fingerprint: rec.fingerprint,
        note: rec.note || '',
        tags: rec.tags || [],
        rotationDays: rec.rotationDays || 0,
        lastRotatedAt: rec.lastRotatedAt,
        rotation: rot,
        updatedAt: rec.updatedAt,
        updatedBy: rec.updatedBy
      });
    }

    if (reveal) {
      this.recordAudit({
        actor,
        action: 'secret.bulk_revealed',
        resourceType: 'environment',
        resourceId: `${proj.id}:${env}`,
        projectId: proj.id,
        env,
        ip,
        details: { count: items.length }
      });
    }

    return {
      projectId: proj.id,
      projectSlug: proj.slug,
      env,
      count: items.length,
      secrets: items
    };
  }

  revealSecret(idOrSlug, envName, keyName, actor = 'admin', ip = null) {
    const proj = this._findProject(idOrSlug);
    const env = this._assertEnv(proj, envName);
    const key = String(keyName || '').trim();
    const rec = (proj.secrets[env] || {})[key];
    if (!rec) {
      const err = new Error(`Secret "${key}" not found in ${proj.slug}/${env}`);
      err.status = 404;
      throw err;
    }
    const dek = this._unwrapDek(proj);
    const aad = buildSecretAad(proj.id, env, key, rec.version);
    const value = aesGcmDecrypt(dek, rec.encrypted, aad);

    this.recordAudit({
      actor,
      action: 'secret.revealed',
      resourceType: 'secret',
      resourceId: `${proj.id}:${env}:${key}`,
      projectId: proj.id,
      env,
      ip,
      details: { key, version: rec.version }
    });

    return {
      projectId: proj.id,
      env,
      key,
      value,
      version: rec.version,
      fingerprint: rec.fingerprint,
      updatedAt: rec.updatedAt
    };
  }

  upsertSecret(idOrSlug, envName, keyName, { value, isSecret, note, tags, rotationDays, lastRotatedAt }, actor = 'admin', ip = null) {
    const proj = this._findProject(idOrSlug);
    const env = this._assertEnv(proj, envName);
    const key = String(keyName || '').trim();
    if (!KEY_REGEX.test(key)) {
      const err = new Error(`Invalid secret key "${key}". Use uppercase letters, digits, and underscores.`);
      err.status = 400;
      throw err;
    }
    if (value === undefined || value === null) {
      const err = new Error('Secret value is required');
      err.status = 400;
      throw err;
    }

    const dek = this._unwrapDek(proj);
    const envMap = proj.secrets[env];
    const existing = envMap[key];
    const nextVersion = existing ? existing.version + 1 : 1;
    const now = new Date().toISOString();
    const strValue = String(value);
    const aad = buildSecretAad(proj.id, env, key, nextVersion);
    const encrypted = aesGcmEncrypt(dek, strValue, aad);
    const fp = secretValueFingerprint(dek, strValue);

    const history = existing ? [...(existing.history || [])] : [];
    if (existing) {
      history.push({
        version: existing.version,
        encrypted: existing.encrypted,
        fingerprint: existing.fingerprint,
        updatedAt: existing.updatedAt,
        updatedBy: existing.updatedBy,
        note: existing.note || ''
      });
    }

    const inferredSecret = isSecret !== undefined
      ? Boolean(isSecret)
      : (existing ? existing.isSecret : /(SECRET|KEY|TOKEN|PASS|PWD|URL|DSN|AUTH|CRED|SIGN|CERT)/i.test(key));

    const record = {
      key,
      version: nextVersion,
      encrypted,
      fingerprint: fp,
      isSecret: inferredSecret,
      note: note !== undefined ? String(note) : (existing ? existing.note : ''),
      tags: Array.isArray(tags) ? tags.map(String) : (existing ? existing.tags : []),
      rotationDays: rotationDays !== undefined ? Number(rotationDays) : (existing ? existing.rotationDays : (inferredSecret ? 90 : 0)),
      lastRotatedAt: lastRotatedAt || now,
      createdAt: existing ? existing.createdAt : now,
      updatedAt: now,
      updatedBy: actor,
      history: history.slice(-25)
    };

    envMap[key] = record;
    proj.updatedAt = now;

    this.recordAudit({
      actor,
      action: existing ? 'secret.updated' : 'secret.created',
      resourceType: 'secret',
      resourceId: `${proj.id}:${env}:${key}`,
      projectId: proj.id,
      env,
      ip,
      details: { key, version: nextVersion, fingerprint: fp, isSecret: inferredSecret }
    });

    return {
      key,
      env,
      projectId: proj.id,
      version: nextVersion,
      fingerprint: fp,
      isSecret: inferredSecret,
      rotationDays: record.rotationDays,
      updatedAt: now,
      created: !existing
    };
  }

  deleteSecret(idOrSlug, envName, keyName, actor = 'admin', ip = null) {
    const proj = this._findProject(idOrSlug);
    const env = this._assertEnv(proj, envName);
    const key = String(keyName || '').trim();
    const envMap = proj.secrets[env];
    if (!envMap[key]) {
      const err = new Error(`Secret "${key}" not found in ${proj.slug}/${env}`);
      err.status = 404;
      throw err;
    }
    const prevVersion = envMap[key].version;
    delete envMap[key];
    proj.updatedAt = new Date().toISOString();

    this.recordAudit({
      actor,
      action: 'secret.deleted',
      resourceType: 'secret',
      resourceId: `${proj.id}:${env}:${key}`,
      projectId: proj.id,
      env,
      ip,
      details: { key, deletedVersion: prevVersion }
    });

    return { deleted: true, key, env, projectId: proj.id };
  }

  getSecretHistory(idOrSlug, envName, keyName) {
    const proj = this._findProject(idOrSlug);
    const env = this._assertEnv(proj, envName);
    const key = String(keyName || '').trim();
    const rec = (proj.secrets[env] || {})[key];
    if (!rec) {
      const err = new Error(`Secret "${key}" not found`);
      err.status = 404;
      throw err;
    }
    const versions = [
      ...(rec.history || []).map((h) => ({
        version: h.version,
        fingerprint: h.fingerprint,
        updatedAt: h.updatedAt,
        updatedBy: h.updatedBy,
        note: h.note || '',
        current: false
      })),
      {
        version: rec.version,
        fingerprint: rec.fingerprint,
        updatedAt: rec.updatedAt,
        updatedBy: rec.updatedBy,
        note: rec.note || '',
        current: true
      }
    ].sort((a, b) => b.version - a.version);

    return { projectId: proj.id, env, key, versions };
  }

  rollbackSecret(idOrSlug, envName, keyName, targetVersion, actor = 'admin', ip = null) {
    const proj = this._findProject(idOrSlug);
    const env = this._assertEnv(proj, envName);
    const key = String(keyName || '').trim();
    const rec = (proj.secrets[env] || {})[key];
    if (!rec) {
      const err = new Error(`Secret "${key}" not found`);
      err.status = 404;
      throw err;
    }
    const verNum = Number(targetVersion);
    const histEntry = (rec.history || []).find((h) => h.version === verNum);
    if (!histEntry) {
      const err = new Error(`Version v${verNum} not found in history for "${key}"`);
      err.status = 404;
      throw err;
    }

    const dek = this._unwrapDek(proj);
    const oldAad = buildSecretAad(proj.id, env, key, histEntry.version);
    const restoredValue = aesGcmDecrypt(dek, histEntry.encrypted, oldAad);

    const res = this.upsertSecret(
      proj.id,
      env,
      key,
      {
        value: restoredValue,
        isSecret: rec.isSecret,
        note: `Rolled back to v${verNum}`,
        tags: rec.tags,
        rotationDays: rec.rotationDays
      },
      actor,
      ip
    );

    this.recordAudit({
      actor,
      action: 'secret.rolled_back',
      resourceType: 'secret',
      resourceId: `${proj.id}:${env}:${key}`,
      projectId: proj.id,
      env,
      ip,
      details: { key, restoredFromVersion: verNum, newVersion: res.version }
    });

    return { ...res, restoredFromVersion: verNum };
  }

  // ---- BULK IMPORT / EXPORT / SNAPSHOTS ----

  importDotenv(idOrSlug, envName, rawText, { overwrite = true, actor = 'admin', ip = null } = {}) {
    const proj = this._findProject(idOrSlug);
    const env = this._assertEnv(proj, envName);
    const parsed = parseDotenv(rawText);
    const scan = scanSecrets(parsed.entries, { envName: env });

    let created = 0;
    let updated = 0;
    let skipped = 0;

    for (const key of parsed.orderedKeys) {
      const exists = Boolean(proj.secrets[env][key]);
      if (exists && !overwrite) {
        skipped += 1;
        continue;
      }
      const res = this.upsertSecret(proj.id, env, key, { value: parsed.entries[key] }, actor, ip);
      if (res.created) created += 1;
      else updated += 1;
    }

    this.recordAudit({
      actor,
      action: 'env.imported',
      resourceType: 'environment',
      resourceId: `${proj.id}:${env}`,
      projectId: proj.id,
      env,
      ip,
      details: { created, updated, skipped, warnings: parsed.warnings.length, leakFindings: scan.findings.length }
    });

    return {
      projectId: proj.id,
      env,
      created,
      updated,
      skipped,
      warnings: parsed.warnings,
      scan
    };
  }

  _decryptEnvMap(proj, env) {
    const dek = this._unwrapDek(proj);
    const envMap = proj.secrets[env] || {};
    const kv = {};
    for (const key of Object.keys(envMap).sort()) {
      const rec = envMap[key];
      const aad = buildSecretAad(proj.id, env, key, rec.version);
      kv[key] = aesGcmDecrypt(dek, rec.encrypted, aad);
    }
    return kv;
  }

  exportEnv(idOrSlug, envName, { format = 'dotenv', resolve = true, actor = 'admin', ip = null } = {}) {
    const proj = this._findProject(idOrSlug);
    const env = this._assertEnv(proj, envName);
    const rawKv = this._decryptEnvMap(proj, env);
    const interp = resolve ? resolveInterpolations(rawKv) : { resolved: rawKv, unresolvedRefs: [], cycles: [] };
    const content = serializeEnv(interp.resolved, format, { project: proj.slug, env });

    this.recordAudit({
      actor,
      action: 'env.exported',
      resourceType: 'environment',
      resourceId: `${proj.id}:${env}`,
      projectId: proj.id,
      env,
      ip,
      details: { format, keyCount: Object.keys(rawKv).length, resolved: Boolean(resolve) }
    });

    return {
      projectId: proj.id,
      projectSlug: proj.slug,
      env,
      format,
      keyCount: Object.keys(rawKv).length,
      entries: interp.resolved,
      unresolvedRefs: interp.unresolvedRefs,
      cycles: interp.cycles,
      content
    };
  }

  createSnapshot(idOrSlug, envName, { name, note = '' }, actor = 'admin', ip = null) {
    const proj = this._findProject(idOrSlug);
    const env = this._assertEnv(proj, envName);
    const envMap = proj.secrets[env] || {};
    const entries = {};
    for (const [key, rec] of Object.entries(envMap)) {
      entries[key] = {
        version: rec.version,
        encrypted: rec.encrypted,
        fingerprint: rec.fingerprint,
        isSecret: rec.isSecret,
        rotationDays: rec.rotationDays,
        tags: rec.tags || []
      };
    }

    const snap = {
      id: randomId('snp'),
      name: String(name || `${env}-${new Date().toISOString().slice(0, 16)}`).trim(),
      env,
      note: String(note || ''),
      entries,
      createdAt: new Date().toISOString(),
      createdBy: actor
    };

    proj.snapshots.push(snap);
    proj.updatedAt = snap.createdAt;
    this.recordAudit({
      actor,
      action: 'snapshot.created',
      resourceType: 'snapshot',
      resourceId: snap.id,
      projectId: proj.id,
      env,
      ip,
      details: { name: snap.name, keyCount: Object.keys(entries).length }
    });

    return {
      id: snap.id,
      name: snap.name,
      env: snap.env,
      note: snap.note,
      keyCount: Object.keys(entries).length,
      createdAt: snap.createdAt,
      createdBy: snap.createdBy
    };
  }

  restoreSnapshot(idOrSlug, snapshotId, actor = 'admin', ip = null) {
    const proj = this._findProject(idOrSlug);
    const snap = (proj.snapshots || []).find((s) => s.id === snapshotId);
    if (!snap) {
      const err = new Error(`Snapshot "${snapshotId}" not found`);
      err.status = 404;
      throw err;
    }

    const env = snap.env;
    const dek = this._unwrapDek(proj);
    const currentKeys = Object.keys(proj.secrets[env] || {});
    const snapKeys = Object.keys(snap.entries || {});

    // Remove keys not present in snapshot
    let removed = 0;
    for (const key of currentKeys) {
      if (!Object.prototype.hasOwnProperty.call(snap.entries, key)) {
        delete proj.secrets[env][key];
        removed += 1;
      }
    }

    // Restore each key from snapshot via upsert (preserves version auditability)
    let restored = 0;
    for (const key of snapKeys) {
      const item = snap.entries[key];
      const aad = buildSecretAad(proj.id, env, key, item.version);
      const plaintext = aesGcmDecrypt(dek, item.encrypted, aad);
      this.upsertSecret(
        proj.id,
        env,
        key,
        {
          value: plaintext,
          isSecret: item.isSecret,
          note: `Restored from snapshot "${snap.name}"`,
          tags: item.tags,
          rotationDays: item.rotationDays
        },
        actor,
        ip
      );
      restored += 1;
    }

    this.recordAudit({
      actor,
      action: 'snapshot.restored',
      resourceType: 'snapshot',
      resourceId: snap.id,
      projectId: proj.id,
      env,
      ip,
      details: { snapshotName: snap.name, restored, removed }
    });

    return { snapshotId: snap.id, env, restored, removed };
  }

  // ---- DIFF, SCHEMA & SCANNER ----

  diffEnvironments(idOrSlug, sourceEnvName, targetEnvName, { reveal = false, actor = 'admin', ip = null } = {}) {
    const proj = this._findProject(idOrSlug);
    const sourceEnv = this._assertEnv(proj, sourceEnvName);
    const targetEnv = this._assertEnv(proj, targetEnvName);
    const dek = this._unwrapDek(proj);

    const buildEntries = (env) => {
      const out = {};
      for (const [key, rec] of Object.entries(proj.secrets[env] || {})) {
        const entry = {
          fingerprint: rec.fingerprint,
          isSecret: rec.isSecret,
          version: rec.version,
          updatedAt: rec.updatedAt
        };
        if (reveal || !rec.isSecret) {
          const aad = buildSecretAad(proj.id, env, key, rec.version);
          entry.value = aesGcmDecrypt(dek, rec.encrypted, aad);
        }
        out[key] = entry;
      }
      return out;
    };

    const diff = computeEnvironmentDiff({
      sourceName: sourceEnv,
      targetName: targetEnv,
      sourceEntries: buildEntries(sourceEnv),
      targetEntries: buildEntries(targetEnv),
      revealValues: reveal
    });

    this.recordAudit({
      actor,
      action: 'env.diffed',
      resourceType: 'project',
      resourceId: proj.id,
      projectId: proj.id,
      env: `${sourceEnv}->${targetEnv}`,
      ip,
      details: { mode: diff.mode, parityScore: diff.parityScore, missingInTarget: diff.summary.missingInTarget }
    });

    return { projectId: proj.id, projectSlug: proj.slug, ...diff };
  }

  syncMissingKeys(idOrSlug, sourceEnvName, targetEnvName, keys = null, actor = 'admin', ip = null) {
    const proj = this._findProject(idOrSlug);
    const sourceEnv = this._assertEnv(proj, sourceEnvName);
    const targetEnv = this._assertEnv(proj, targetEnvName);
    const dek = this._unwrapDek(proj);

    const srcMap = proj.secrets[sourceEnv] || {};
    const tgtMap = proj.secrets[targetEnv] || {};
    const candidateKeys = Array.isArray(keys) && keys.length
      ? keys
      : Object.keys(srcMap).filter((k) => !Object.prototype.hasOwnProperty.call(tgtMap, k));

    const synced = [];
    for (const key of candidateKeys) {
      const rec = srcMap[key];
      if (!rec) continue;
      const aad = buildSecretAad(proj.id, sourceEnv, key, rec.version);
      const val = aesGcmDecrypt(dek, rec.encrypted, aad);
      this.upsertSecret(
        proj.id,
        targetEnv,
        key,
        {
          value: val,
          isSecret: rec.isSecret,
          note: `Synced from ${sourceEnv}`,
          tags: rec.tags,
          rotationDays: rec.rotationDays
        },
        actor,
        ip
      );
      synced.push(key);
    }

    return { sourceEnv, targetEnv, syncedCount: synced.length, syncedKeys: synced };
  }

  updateSchema(idOrSlug, rules, actor = 'admin', ip = null) {
    const proj = this._findProject(idOrSlug);
    if (!Array.isArray(rules)) {
      const err = new Error('Schema rules must be an array');
      err.status = 400;
      throw err;
    }
    proj.schema = rules.map((r) => ({
      key: String(r.key || '').trim(),
      required: Boolean(r.required),
      type: String(r.type || 'string'),
      minLength: r.minLength ? Number(r.minLength) : 0,
      pattern: r.pattern ? String(r.pattern) : '',
      allowedValues: Array.isArray(r.allowedValues) ? r.allowedValues.map(String) : [],
      description: String(r.description || '')
    })).filter((r) => KEY_REGEX.test(r.key));

    proj.updatedAt = new Date().toISOString();
    this.recordAudit({
      actor,
      action: 'schema.updated',
      resourceType: 'project',
      resourceId: proj.id,
      projectId: proj.id,
      ip,
      details: { ruleCount: proj.schema.length }
    });
    return { projectId: proj.id, schema: proj.schema };
  }

  validateEnvSchema(idOrSlug, envName) {
    const proj = this._findProject(idOrSlug);
    const env = this._assertEnv(proj, envName);
    const kv = this._decryptEnvMap(proj, env);
    const result = validateAgainstSchema(kv, proj.schema || []);
    return { projectId: proj.id, projectSlug: proj.slug, env, ...result };
  }

  scanProjectEnv(idOrSlug, envName) {
    const proj = this._findProject(idOrSlug);
    const env = this._assertEnv(proj, envName);
    const kv = this._decryptEnvMap(proj, env);
    const scan = scanSecrets(kv, { envName: env });
    const schemaCheck = validateAgainstSchema(kv, proj.schema || []);
    return {
      projectId: proj.id,
      projectSlug: proj.slug,
      env,
      ...scan,
      schemaCheck
    };
  }

  // ---- ROTATION RADAR ----

  getRotationRadar() {
    const nowMs = Date.now();
    const items = [];
    let overdue = 0;
    let dueSoon = 0;
    let compliant = 0;

    for (const proj of this.state.projects) {
      for (const env of proj.environments) {
        for (const [key, rec] of Object.entries(proj.secrets[env] || {})) {
          const rot = this._computeRotationStatus(rec, nowMs);
          if (rot.status === 'OVERDUE') overdue += 1;
          else if (rot.status === 'DUE_SOON') dueSoon += 1;
          else if (rot.status === 'OK') compliant += 1;

          if (rec.rotationDays > 0) {
            items.push({
              projectId: proj.id,
              projectSlug: proj.slug,
              projectName: proj.name,
              env,
              key,
              version: rec.version,
              rotationDays: rec.rotationDays,
              lastRotatedAt: rec.lastRotatedAt,
              ageDays: rot.ageDays,
              daysRemaining: rot.daysRemaining,
              status: rot.status
            });
          }
        }
      }
    }

    items.sort((a, b) => (a.daysRemaining ?? 9999) - (b.daysRemaining ?? 9999));
    return { overdue, dueSoon, compliant, totalTracked: items.length, items };
  }

  // ---- SERVICE TOKENS ----

  listTokens() {
    return this.state.tokens.map((t) => ({
      id: t.id,
      name: t.name,
      prefix: t.prefix,
      projectId: t.projectId,
      environments: t.environments,
      permissions: t.permissions,
      expiresAt: t.expiresAt,
      createdAt: t.createdAt,
      lastUsedAt: t.lastUsedAt,
      useCount: t.useCount,
      revokedAt: t.revokedAt,
      active: !t.revokedAt && (!t.expiresAt || new Date(t.expiresAt).getTime() > Date.now())
    }));
  }

  createToken({ name, projectId = '*', environments = ['*'], permissions = ['read'], expiresInDays = 90 }, actor = 'admin', ip = null) {
    if (!name || !String(name).trim()) {
      const err = new Error('Token name is required');
      err.status = 400;
      throw err;
    }
    const validPerms = ['read', 'write', 'diff', 'share'];
    const cleanPerms = Array.from(new Set((Array.isArray(permissions) ? permissions : ['read']).filter((p) => validPerms.includes(p))));
    if (cleanPerms.length === 0) {
      const err = new Error('At least one valid permission (read, write, diff, share) is required');
      err.status = 400;
      throw err;
    }

    const minted = mintServiceToken();
    const now = new Date();
    const expiresAt = expiresInDays && Number(expiresInDays) > 0
      ? new Date(now.getTime() + Number(expiresInDays) * 86_400_000).toISOString()
      : null;

    const record = {
      id: randomId('tok'),
      name: String(name).trim(),
      prefix: minted.prefix,
      tokenHash: minted.tokenHash,
      projectId: projectId || '*',
      environments: Array.isArray(environments) && environments.length ? environments : ['*'],
      permissions: cleanPerms,
      expiresAt,
      createdAt: now.toISOString(),
      lastUsedAt: null,
      useCount: 0,
      revokedAt: null
    };

    this.state.tokens.push(record);
    this.recordAudit({
      actor,
      action: 'token.created',
      resourceType: 'token',
      resourceId: record.id,
      projectId: record.projectId === '*' ? null : record.projectId,
      ip,
      details: { name: record.name, prefix: record.prefix, permissions: cleanPerms, environments: record.environments }
    });

    return {
      id: record.id,
      name: record.name,
      prefix: record.prefix,
      plainToken: minted.token, // Shown ONLY ONCE
      projectId: record.projectId,
      environments: record.environments,
      permissions: record.permissions,
      expiresAt: record.expiresAt,
      createdAt: record.createdAt
    };
  }

  revokeToken(tokenId, actor = 'admin', ip = null) {
    const tok = this.state.tokens.find((t) => t.id === tokenId);
    if (!tok) {
      const err = new Error(`Token "${tokenId}" not found`);
      err.status = 404;
      throw err;
    }
    tok.revokedAt = new Date().toISOString();
    this.recordAudit({
      actor,
      action: 'token.revoked',
      resourceType: 'token',
      resourceId: tok.id,
      ip,
      details: { name: tok.name, prefix: tok.prefix }
    });
    return { revoked: true, id: tok.id, revokedAt: tok.revokedAt };
  }

  findTokenByHash(hash) {
    return this.state.tokens.find((t) => t.tokenHash === hash) || null;
  }

  recordTokenUsage(tokenId) {
    const tok = this.state.tokens.find((t) => t.id === tokenId);
    if (tok) {
      tok.useCount += 1;
      tok.lastUsedAt = new Date().toISOString();
      this.save();
    }
  }

  // ---- EPHEMERAL BURN-AFTER-READ SHARES ----

  _isShareExpired(share, nowMs = Date.now()) {
    return Boolean(share.expiresAt && new Date(share.expiresAt).getTime() <= nowMs);
  }

  _summarizeShare(share) {
    const expired = this._isShareExpired(share);
    const status = share.burnedAt ? 'BURNED' : (expired ? 'EXPIRED' : 'ACTIVE');
    return {
      id: share.id,
      title: share.title,
      note: share.note,
      status,
      passphraseProtected: Boolean(share.passphraseProtected),
      zeroKnowledgeClientKey: Boolean(share.zeroKnowledgeClientKey),
      maxViews: share.maxViews,
      views: share.views,
      remainingViews: status === 'ACTIVE' ? Math.max(0, share.maxViews - share.views) : 0,
      expiresAt: share.expiresAt,
      burnedAt: share.burnedAt,
      burnedReason: share.burnedReason,
      createdAt: share.createdAt,
      createdBy: share.createdBy
    };
  }

  listShares() {
    return this.state.shares
      .map((s) => this._summarizeShare(s))
      .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  }

  createShare({
    title = 'One-Time Secret Drop',
    note = '',
    payload,
    passphrase = '',
    zeroKnowledgeClientKey = false,
    maxViews = 1,
    ttlMinutes = 60
  }, actor = 'admin', ip = null) {
    if (payload === undefined || payload === null || String(payload).length === 0) {
      const err = new Error('Share payload is required');
      err.status = 400;
      throw err;
    }

    const id = randomId('shr');
    const cleanMaxViews = Math.min(20, Math.max(1, Number(maxViews) || 1));
    const cleanTtl = Math.min(10080, Math.max(1, Number(ttlMinutes) || 60)); // 1 min to 7 days
    const now = new Date();
    const expiresAt = new Date(now.getTime() + cleanTtl * 60_000).toISOString();
    const kekVersion = this.state.keyring.activeKekVersion;

    let innerBlob = String(payload);
    let passphraseProtected = false;

    if (passphrase && String(passphrase).trim()) {
      passphraseProtected = true;
      const passEnc = encryptWithPassphrase(innerBlob, String(passphrase), `envguard:share-pass:${id}`);
      innerBlob = JSON.stringify(passEnc);
    }

    const encryptedPayload = aesGcmEncrypt(this.kekBuffer, innerBlob, buildShareAad(id, kekVersion));

    const record = {
      id,
      title: String(title || 'One-Time Secret Drop').trim(),
      note: String(note || '').trim(),
      kekVersion,
      encryptedPayload,
      passphraseProtected,
      zeroKnowledgeClientKey: Boolean(zeroKnowledgeClientKey),
      maxViews: cleanMaxViews,
      views: 0,
      expiresAt,
      burnedAt: null,
      burnedReason: null,
      createdAt: now.toISOString(),
      createdBy: actor,
      accessLog: []
    };

    this.state.shares.push(record);
    this.recordAudit({
      actor,
      action: 'share.created',
      resourceType: 'share',
      resourceId: id,
      ip,
      details: {
        title: record.title,
        maxViews: cleanMaxViews,
        ttlMinutes: cleanTtl,
        passphraseProtected,
        zeroKnowledgeClientKey: record.zeroKnowledgeClientKey
      }
    });

    return this._summarizeShare(record);
  }

  getShareMeta(shareId) {
    const share = this.state.shares.find((s) => s.id === shareId);
    if (!share) {
      const err = new Error('Secret drop not found');
      err.status = 404;
      throw err;
    }
    // Zero-leakage metadata: NEVER includes encryptedPayload or plaintext
    return this._summarizeShare(share);
  }

  claimShare(shareId, { passphrase = '', ip = null, userAgent = '' } = {}) {
    const share = this.state.shares.find((s) => s.id === shareId);
    if (!share) {
      const err = new Error('Secret drop not found');
      err.status = 404;
      throw err;
    }
    if (share.burnedAt) {
      const err = new Error('This secret drop has already been burned and permanently destroyed.');
      err.status = 410;
      err.code = 'SHARE_BURNED';
      throw err;
    }
    if (this._isShareExpired(share)) {
      share.burnedAt = new Date().toISOString();
      share.burnedReason = 'EXPIRED';
      share.encryptedPayload = null;
      this.save();
      const err = new Error('This secret drop has expired and been purged.');
      err.status = 410;
      err.code = 'SHARE_EXPIRED';
      throw err;
    }

    const aad = buildShareAad(share.id, share.kekVersion || this.state.keyring.activeKekVersion);
    let decrypted = aesGcmDecrypt(this.kekBuffer, share.encryptedPayload, aad);

    if (share.passphraseProtected) {
      if (!passphrase) {
        const err = new Error('Passphrase is required to unlock this secret drop');
        err.status = 401;
        err.code = 'PASSPHRASE_REQUIRED';
        throw err;
      }
      try {
        const passObj = JSON.parse(decrypted);
        decrypted = decryptWithPassphrase(passObj, String(passphrase), `envguard:share-pass:${share.id}`);
      } catch {
        const err = new Error('Invalid passphrase');
        err.status = 403;
        err.code = 'INVALID_PASSPHRASE';
        throw err;
      }
    }

    share.views += 1;
    const now = new Date().toISOString();
    share.accessLog.push({ at: now, ip, userAgent: String(userAgent || '').slice(0, 120) });

    let burnedNow = false;
    if (share.views >= share.maxViews) {
      share.burnedAt = now;
      share.burnedReason = 'MAX_VIEWS_REACHED';
      // Cryptographic erasure: wipe ciphertext from store immediately!
      share.encryptedPayload = null;
      burnedNow = true;
    }

    this.recordAudit({
      actor: 'public:share-recipient',
      action: burnedNow ? 'share.claimed_and_burned' : 'share.claimed',
      resourceType: 'share',
      resourceId: share.id,
      ip,
      details: { views: share.views, maxViews: share.maxViews, burnedNow }
    });

    return {
      id: share.id,
      title: share.title,
      note: share.note,
      payload: decrypted,
      zeroKnowledgeClientKey: Boolean(share.zeroKnowledgeClientKey),
      views: share.views,
      maxViews: share.maxViews,
      remainingViews: Math.max(0, share.maxViews - share.views),
      burnedNow,
      claimedAt: now
    };
  }

  burnShare(shareId, reason = 'MANUAL_BURN', actor = 'admin', ip = null) {
    const share = this.state.shares.find((s) => s.id === shareId);
    if (!share) {
      const err = new Error(`Share "${shareId}" not found`);
      err.status = 404;
      throw err;
    }
    if (!share.burnedAt) {
      share.burnedAt = new Date().toISOString();
      share.burnedReason = reason;
      share.encryptedPayload = null;
      this.recordAudit({
        actor,
        action: 'share.burned',
        resourceType: 'share',
        resourceId: share.id,
        ip,
        details: { reason }
      });
    }
    return this._summarizeShare(share);
  }

  // ---- WEBHOOKS ----

  listWebhooks() {
    return this.state.webhooks.map((w) => ({
      id: w.id,
      name: w.name,
      url: w.url,
      events: w.events,
      active: w.active,
      secretHint: `${w.secret.slice(0, 8)}••••`,
      createdAt: w.createdAt
    }));
  }

  getActiveWebhooksForEvent(eventType) {
    return this.state.webhooks.filter(
      (w) => w.active && (w.events.includes('*') || w.events.includes(eventType))
    );
  }

  createWebhook({ name, url, secret, events = ['*'] }, actor = 'admin', ip = null) {
    const rec = {
      id: randomId('whk'),
      name: String(name || 'Security Webhook').trim(),
      url: String(url).trim(),
      secret: secret && String(secret).trim() ? String(secret).trim() : `whsec_${generateRawKeyHex().slice(0, 32)}`,
      events: Array.isArray(events) && events.length ? events.map(String) : ['*'],
      active: true,
      createdAt: new Date().toISOString()
    };
    this.state.webhooks.push(rec);
    this.recordAudit({
      actor,
      action: 'webhook.created',
      resourceType: 'webhook',
      resourceId: rec.id,
      ip,
      details: { name: rec.name, url: rec.url, events: rec.events }
    });
    return { ...rec };
  }

  deleteWebhook(webhookId, actor = 'admin', ip = null) {
    const idx = this.state.webhooks.findIndex((w) => w.id === webhookId);
    if (idx === -1) {
      const err = new Error(`Webhook "${webhookId}" not found`);
      err.status = 404;
      throw err;
    }
    const [removed] = this.state.webhooks.splice(idx, 1);
    this.recordAudit({
      actor,
      action: 'webhook.deleted',
      resourceType: 'webhook',
      resourceId: removed.id,
      ip,
      details: { name: removed.name }
    });
    return { deleted: true, id: removed.id };
  }

  recordWebhookDelivery(delivery) {
    this.state.webhookDeliveries.unshift(delivery);
    if (this.state.webhookDeliveries.length > 200) {
      this.state.webhookDeliveries = this.state.webhookDeliveries.slice(0, 200);
    }
    this.save();
  }

  listWebhookDeliveries(limit = 50) {
    return this.state.webhookDeliveries.slice(0, limit);
  }

  // ---- OVERVIEW & METRICS ----

  getOverview() {
    const projects = this.listProjects();
    const totalSecrets = projects.reduce((sum, p) => sum + p.totalSecrets, 0);
    const totalEnvironments = projects.reduce((sum, p) => sum + p.environments.length, 0);
    const radar = this.getRotationRadar();
    const tokens = this.listTokens();
    const shares = this.listShares();
    const auditVerification = this.verifyAudit();

    // Compute quick drift alerts across projects that have dev/staging/prod
    const driftAlerts = [];
    for (const proj of this.state.projects) {
      if (proj.environments.includes('development') && proj.environments.includes('production')) {
        const srcKeys = Object.keys(proj.secrets.development || {});
        const tgtKeys = Object.keys(proj.secrets.production || {});
        const missing = srcKeys.filter((k) => !tgtKeys.includes(k));
        const extra = tgtKeys.filter((k) => !srcKeys.includes(k));
        if (missing.length || extra.length) {
          driftAlerts.push({
            projectId: proj.id,
            projectSlug: proj.slug,
            projectName: proj.name,
            pair: 'development → production',
            missingInTarget: missing.length,
            extraInTarget: extra.length
          });
        }
      }
    }

    return {
      kpis: {
        projects: projects.length,
        environments: totalEnvironments,
        totalSecrets,
        overdueRotations: radar.overdue,
        dueSoonRotations: radar.dueSoon,
        activeTokens: tokens.filter((t) => t.active).length,
        activeShares: shares.filter((s) => s.status === 'ACTIVE').length,
        burnedShares: shares.filter((s) => s.status === 'BURNED').length,
        auditEntries: this.state.auditLog.length,
        auditChainValid: auditVerification.valid
      },
      keyring: this.getKeyringSummary(),
      rotationRadar: radar,
      driftAlerts,
      auditVerification,
      recentAudit: this.state.auditLog.slice(-10).reverse()
    };
  }
}
