import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  GENESIS_HASH,
  computeEventHash,
  verifyTenantChain,
  buildMerkleTree,
  generateInclusionProof
} from './merkle-chain.js';
import { redactPii } from './pii-redactor.js';
import { computeStateDiff } from './diff-engine.js';
import { generateToken, hashToken } from './security.js';
import { populateSeedData } from './seed.js';

const VALID_SEVERITIES = new Set(['info', 'low', 'medium', 'high', 'critical']);
const VALID_OUTCOMES = new Set(['success', 'failure', 'denied']);
const VALID_SCOPES = new Set(['read', 'ingest', 'export', 'manage', 'admin']);
const VALID_SIEM_FORMATS = new Set(['json', 'cef', 'datadog', 'slack']);

function makeId(prefix) {
  return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

function slugify(str) {
  return String(str || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48) || makeId('tenant');
}

export class AuditLedgerStore {
  constructor(dataFile, { seed = true } = {}) {
    this.dataFile = dataFile;
    this.state = {
      version: 1,
      portalSigningSecret: `al_psec_${crypto.randomBytes(24).toString('hex')}`,
      tenants: [],
      eventsByTenant: {},
      checkpoints: [],
      piiRules: [],
      legalHolds: [],
      siemStreams: [],
      siemDeliveries: [],
      tokens: []
    };

    if (dataFile && fs.existsSync(dataFile)) {
      this._loadFromDisk();
    } else {
      if (seed) {
        populateSeedData(this);
      }
      this.save();
    }
  }

  _loadFromDisk() {
    try {
      const raw = fs.readFileSync(this.dataFile, 'utf8');
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object') {
        this.state = {
          version: 1,
          portalSigningSecret: parsed.portalSigningSecret || `al_psec_${crypto.randomBytes(24).toString('hex')}`,
          tenants: Array.isArray(parsed.tenants) ? parsed.tenants : [],
          eventsByTenant: parsed.eventsByTenant && typeof parsed.eventsByTenant === 'object' ? parsed.eventsByTenant : {},
          checkpoints: Array.isArray(parsed.checkpoints) ? parsed.checkpoints : [],
          piiRules: Array.isArray(parsed.piiRules) ? parsed.piiRules : [],
          legalHolds: Array.isArray(parsed.legalHolds) ? parsed.legalHolds : [],
          siemStreams: Array.isArray(parsed.siemStreams) ? parsed.siemStreams : [],
          siemDeliveries: Array.isArray(parsed.siemDeliveries) ? parsed.siemDeliveries : [],
          tokens: Array.isArray(parsed.tokens) ? parsed.tokens : []
        };
      }
    } catch {
      // Fall back to fresh state if corrupted
    }
  }

  save() {
    if (!this.dataFile) return;
    const dir = path.dirname(this.dataFile);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    const tmp = `${this.dataFile}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmp, this.dataFile);
  }

  getPortalSigningSecret() {
    return this.state.portalSigningSecret;
  }

  // ---- Tenants ----
  listTenants() {
    return this.state.tenants.map((t) => {
      const events = this.state.eventsByTenant[t.id] || [];
      const activeHolds = this.state.legalHolds.filter((h) => h.tenantId === t.id && h.active).length;
      const checkpoints = this.state.checkpoints.filter((c) => c.tenantId === t.id);
      return {
        ...t,
        eventCount: events.length,
        activeLegalHolds: activeHolds,
        checkpointCount: checkpoints.length,
        latestMerkleRoot: checkpoints[0]?.merkleRoot || null
      };
    });
  }

  findTenantById(id) {
    return this.state.tenants.find((t) => t.id === id) || null;
  }

  createTenant(input = {}) {
    const name = String(input.name || '').trim();
    if (!name) throw new Error('Tenant name is required');
    const id = input.id ? slugify(input.id) : slugify(name);
    if (this.findTenantById(id)) {
      throw new Error(`Tenant "${id}" already exists`);
    }
    const tenant = {
      id,
      name,
      plan: String(input.plan || 'enterprise').trim(),
      retentionDays: Math.max(1, Math.min(3650, Number(input.retentionDays || 365))),
      brandingName: String(input.brandingName || name).trim(),
      brandingAccent: String(input.brandingAccent || '#06b6d4').trim(),
      lastSeq: 0,
      headHash: GENESIS_HASH,
      chainBasePrevHash: GENESIS_HASH,
      createdAt: new Date().toISOString()
    };
    this.state.tenants.push(tenant);
    this.state.eventsByTenant[id] = [];
    this.save();
    return tenant;
  }

  updateTenant(id, patch = {}) {
    const tenant = this.findTenantById(id);
    if (!tenant) return null;
    if (patch.name !== undefined && String(patch.name).trim()) tenant.name = String(patch.name).trim();
    if (patch.plan !== undefined) tenant.plan = String(patch.plan).trim();
    if (patch.retentionDays !== undefined) {
      tenant.retentionDays = Math.max(1, Math.min(3650, Number(patch.retentionDays) || 365));
    }
    if (patch.brandingName !== undefined) tenant.brandingName = String(patch.brandingName).trim();
    if (patch.brandingAccent !== undefined) tenant.brandingAccent = String(patch.brandingAccent).trim();
    this.save();
    return tenant;
  }

  // ---- Events & Tamper-Evident Ingestion ----
  listTenantEventsRaw(tenantId) {
    return this.state.eventsByTenant[tenantId] || [];
  }

  findEventById(eventId) {
    for (const tenant of this.state.tenants) {
      const list = this.state.eventsByTenant[tenant.id] || [];
      const found = list.find((ev) => ev.id === eventId);
      if (found) return found;
    }
    return null;
  }

  appendEvent(input = {}, { skipSave = false } = {}) {
    const tenantId = slugify(input.tenantId || '');
    if (!input.tenantId || !tenantId) throw new Error('tenantId is required');
    let tenant = this.findTenantById(tenantId);
    if (!tenant) {
      if (input.autoCreateTenant) {
        tenant = this.createTenant({ id: tenantId, name: input.tenantName || tenantId });
      } else {
        throw new Error(`Unknown tenant "${tenantId}"`);
      }
    }

    const action = String(input.action || '').trim();
    if (!action) throw new Error('action is required (e.g. "role.updated", "api_key.rotated")');

    const events = this.state.eventsByTenant[tenant.id] || (this.state.eventsByTenant[tenant.id] = []);

    // Idempotency check
    const idempotencyKey = input.idempotencyKey ? String(input.idempotencyKey).trim() : null;
    if (idempotencyKey) {
      const dup = events.find((e) => e.idempotencyKey === idempotencyKey);
      if (dup) {
        return { event: dup, deduplicated: true };
      }
    }

    const category = String(input.category || action.split('.')[0] || 'general').trim().toLowerCase();
    const severity = VALID_SEVERITIES.has(String(input.severity || 'info').toLowerCase())
      ? String(input.severity || 'info').toLowerCase()
      : 'info';
    const outcome = VALID_OUTCOMES.has(String(input.outcome || 'success').toLowerCase())
      ? String(input.outcome || 'success').toLowerCase()
      : 'success';

    const applicableRules = this.state.piiRules.filter(
      (r) => r.enabled !== false && (r.tenantId === '*' || r.tenantId === tenant.id)
    );

    const rawBundle = {
      actor: {
        id: String(input.actor?.id || 'system'),
        type: String(input.actor?.type || 'user'),
        name: String(input.actor?.name || ''),
        email: String(input.actor?.email || ''),
        role: String(input.actor?.role || '')
      },
      target: {
        type: String(input.target?.type || 'resource'),
        id: String(input.target?.id || ''),
        name: String(input.target?.name || '')
      },
      context: {
        ip: String(input.context?.ip || ''),
        userAgent: String(input.context?.userAgent || ''),
        requestId: String(input.context?.requestId || ''),
        region: String(input.context?.region || '')
      },
      before: input.before ?? null,
      after: input.after ?? null,
      metadata: input.metadata && typeof input.metadata === 'object' ? input.metadata : {}
    };

    const { sanitized, redactedFields } = redactPii(rawBundle, applicableRules);

    const changes = Array.isArray(input.changes) && input.changes.length > 0
      ? input.changes
      : (sanitized.before !== null || sanitized.after !== null)
        ? computeStateDiff(sanitized.before, sanitized.after)
        : [];

    const nowIso = new Date().toISOString();
    const occurredAt = input.occurredAt && Number.isFinite(new Date(input.occurredAt).getTime())
      ? new Date(input.occurredAt).toISOString()
      : nowIso;

    const seq = (tenant.lastSeq || 0) + 1;
    const prevHash = tenant.headHash || GENESIS_HASH;

    const record = {
      id: makeId('evt'),
      tenantId: tenant.id,
      seq,
      occurredAt,
      receivedAt: nowIso,
      action,
      category,
      severity,
      outcome,
      actor: sanitized.actor,
      target: sanitized.target,
      context: sanitized.context,
      changes,
      metadata: sanitized.metadata,
      redactedFields,
      idempotencyKey,
      prevHash
    };
    record.entryHash = computeEventHash(record, prevHash);

    events.push(record);
    tenant.lastSeq = seq;
    tenant.headHash = record.entryHash;

    if (!skipSave) this.save();
    return { event: record, deduplicated: false };
  }

  queryEvents(filters = {}) {
    const tenantIds = filters.tenantId && filters.tenantId !== '*'
      ? [filters.tenantId]
      : this.state.tenants.map((t) => t.id);

    let combined = [];
    for (const tid of tenantIds) {
      const list = this.state.eventsByTenant[tid] || [];
      for (const ev of list) combined.push(ev);
    }

    const fromMs = filters.from && Number.isFinite(new Date(filters.from).getTime()) ? new Date(filters.from).getTime() : null;
    const toMs = filters.to && Number.isFinite(new Date(filters.to).getTime()) ? new Date(filters.to).getTime() : null;
    const q = filters.q ? String(filters.q).trim().toLowerCase() : '';

    combined = combined.filter((ev) => {
      if (filters.action && !ev.action.toLowerCase().includes(String(filters.action).toLowerCase())) return false;
      if (filters.category && ev.category !== String(filters.category).toLowerCase()) return false;
      if (filters.severity && ev.severity !== String(filters.severity).toLowerCase()) return false;
      if (filters.outcome && ev.outcome !== String(filters.outcome).toLowerCase()) return false;
      if (filters.targetId && ev.target?.id !== filters.targetId) return false;
      if (filters.actor) {
        const a = String(filters.actor).toLowerCase();
        const actorHay = `${ev.actor?.id || ''} ${ev.actor?.email || ''} ${ev.actor?.name || ''}`.toLowerCase();
        if (!actorHay.includes(a)) return false;
      }
      if (fromMs !== null && new Date(ev.occurredAt).getTime() < fromMs) return false;
      if (toMs !== null && new Date(ev.occurredAt).getTime() > toMs) return false;
      if (q) {
        const hay = `${ev.id} ${ev.tenantId} ${ev.action} ${ev.category} ${ev.actor?.email || ''} ${ev.actor?.name || ''} ${ev.actor?.id || ''} ${ev.target?.type || ''} ${ev.target?.id || ''} ${ev.target?.name || ''} ${ev.context?.ip || ''} ${JSON.stringify(ev.changes || [])} ${JSON.stringify(ev.metadata || {})}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    combined.sort((a, b) => {
      const tDiff = new Date(b.occurredAt).getTime() - new Date(a.occurredAt).getTime();
      if (tDiff !== 0) return tDiff;
      return b.seq - a.seq;
    });

    const total = combined.length;
    const offset = Math.max(0, Number(filters.offset || 0));
    const limit = Math.min(500, Math.max(1, Number(filters.limit || 100)));
    return {
      total,
      offset,
      limit,
      events: combined.slice(offset, offset + limit)
    };
  }

  purgeTenantEvents(tenantId, eventIdsToRemove, { actor = 'system:retention', retentionDays = 365, cutoffIso = '' } = {}) {
    const tenant = this.findTenantById(tenantId);
    if (!tenant) return 0;
    const removeSet = new Set(eventIdsToRemove);
    const existing = this.state.eventsByTenant[tenantId] || [];
    const removed = existing.filter((ev) => removeSet.has(ev.id));
    if (removed.length === 0) return 0;

    const remaining = existing.filter((ev) => !removeSet.has(ev.id));
    // Re-anchor chain base hash to the previous hash of the first remaining event so suffix stays verifiable
    if (remaining.length > 0) {
      tenant.chainBasePrevHash = remaining[0].prevHash;
    } else {
      tenant.chainBasePrevHash = tenant.headHash;
    }
    this.state.eventsByTenant[tenantId] = remaining;

    // Append a tamper-evident retention purge tombstone event
    this.appendEvent({
      tenantId,
      action: 'retention.purged',
      category: 'compliance',
      severity: 'medium',
      outcome: 'success',
      actor: { id: actor, type: 'system', name: 'Retention Policy Engine' },
      target: { type: 'tenant_ledger', id: tenantId, name: tenant.name },
      metadata: {
        purgedCount: removed.length,
        retentionDays,
        cutoffIso,
        firstPurgedSeq: removed[0].seq,
        lastPurgedSeq: removed[removed.length - 1].seq,
        lastPurgedHash: removed[removed.length - 1].entryHash
      }
    }, { skipSave: true });

    this.save();
    return removed.length;
  }

  // ---- Merkle Checkpoints & Inclusion Proofs ----
  createCheckpoint(tenantId, actor = 'system:checkpoint', { skipSave = false } = {}) {
    const tenant = this.findTenantById(tenantId);
    if (!tenant) throw new Error(`Unknown tenant "${tenantId}"`);
    const events = this.state.eventsByTenant[tenantId] || [];
    if (events.length === 0) {
      throw new Error(`Tenant "${tenantId}" has no events to checkpoint`);
    }

    const hashes = events.map((e) => e.entryHash);
    const tree = buildMerkleTree(hashes);
    const cp = {
      id: makeId('cp'),
      tenantId,
      createdAt: new Date().toISOString(),
      createdBy: actor,
      firstSeq: events[0].seq,
      lastSeq: events[events.length - 1].seq,
      leafCount: events.length,
      headHash: events[events.length - 1].entryHash,
      merkleRoot: tree.root,
      eventIds: events.map((e) => e.id),
      entryHashes: hashes
    };

    this.state.checkpoints.unshift(cp);
    if (!skipSave) this.save();
    return this._publicCheckpoint(cp);
  }

  _publicCheckpoint(cp) {
    return {
      id: cp.id,
      tenantId: cp.tenantId,
      createdAt: cp.createdAt,
      createdBy: cp.createdBy,
      firstSeq: cp.firstSeq,
      lastSeq: cp.lastSeq,
      leafCount: cp.leafCount,
      headHash: cp.headHash,
      merkleRoot: cp.merkleRoot
    };
  }

  listCheckpoints(tenantId = null) {
    return this.state.checkpoints
      .filter((c) => !tenantId || tenantId === '*' || c.tenantId === tenantId)
      .map((c) => this._publicCheckpoint(c));
  }

  getEventInclusionProof(eventId) {
    const ev = this.findEventById(eventId);
    if (!ev) return null;

    // Prefer latest checkpoint that includes this event; otherwise compute live Merkle tree for current tenant ledger
    const cp = this.state.checkpoints.find(
      (c) => c.tenantId === ev.tenantId && Array.isArray(c.eventIds) && c.eventIds.includes(ev.id)
    );

    if (cp) {
      const idx = cp.eventIds.indexOf(ev.id);
      const proof = generateInclusionProof(cp.entryHashes, idx);
      return {
        anchored: true,
        checkpointId: cp.id,
        checkpointCreatedAt: cp.createdAt,
        tenantId: ev.tenantId,
        eventId: ev.id,
        seq: ev.seq,
        ...proof
      };
    }

    const events = this.state.eventsByTenant[ev.tenantId] || [];
    const idx = events.findIndex((e) => e.id === ev.id);
    if (idx === -1) return null;
    const proof = generateInclusionProof(events.map((e) => e.entryHash), idx);
    return {
      anchored: false,
      checkpointId: null,
      checkpointCreatedAt: null,
      tenantId: ev.tenantId,
      eventId: ev.id,
      seq: ev.seq,
      ...proof
    };
  }

  verifyTenant(tenantId) {
    const tenant = this.findTenantById(tenantId);
    if (!tenant) return null;
    const events = this.state.eventsByTenant[tenantId] || [];
    const chain = verifyTenantChain(events, tenant.chainBasePrevHash || null);
    const checkpoints = this.listCheckpoints(tenantId);
    return {
      tenantId,
      tenantName: tenant.name,
      ...chain,
      latestCheckpoint: checkpoints[0] || null
    };
  }

  // ---- PII Rules ----
  listPiiRules(tenantId = null) {
    return this.state.piiRules.filter((r) => !tenantId || tenantId === '*' || r.tenantId === '*' || r.tenantId === tenantId);
  }

  createPiiRule(input = {}) {
    const field = String(input.field || '').trim();
    if (!field) throw new Error('field name or dot-path is required');
    const mode = ['mask', 'hash', 'drop'].includes(String(input.mode || 'mask')) ? String(input.mode || 'mask') : 'mask';
    const rule = {
      id: makeId('pii'),
      name: String(input.name || `Redact ${field}`).trim(),
      field,
      mode,
      tenantId: input.tenantId ? String(input.tenantId).trim() : '*',
      enabled: input.enabled !== false,
      createdAt: new Date().toISOString()
    };
    this.state.piiRules.push(rule);
    this.save();
    return rule;
  }

  updatePiiRule(id, patch = {}) {
    const rule = this.state.piiRules.find((r) => r.id === id);
    if (!rule) return null;
    if (patch.enabled !== undefined) rule.enabled = Boolean(patch.enabled);
    if (patch.mode && ['mask', 'hash', 'drop'].includes(patch.mode)) rule.mode = patch.mode;
    this.save();
    return rule;
  }

  deletePiiRule(id) {
    const idx = this.state.piiRules.findIndex((r) => r.id === id);
    if (idx === -1) return false;
    this.state.piiRules.splice(idx, 1);
    this.save();
    return true;
  }

  // ---- Legal Holds ----
  listLegalHolds({ tenantId = null } = {}) {
    return this.state.legalHolds.filter((h) => !tenantId || tenantId === '*' || h.tenantId === tenantId);
  }

  createLegalHold(input = {}, actor = 'admin') {
    const tenantId = slugify(input.tenantId || '');
    if (!this.findTenantById(tenantId)) throw new Error(`Unknown tenant "${tenantId}"`);
    const name = String(input.name || '').trim();
    if (!name) throw new Error('Legal hold name/matter is required');
    const scope = ['tenant', 'target', 'actor'].includes(input.scope) ? input.scope : 'tenant';
    const hold = {
      id: makeId('hold'),
      tenantId,
      name,
      matterNumber: String(input.matterNumber || '').trim(),
      reason: String(input.reason || '').trim(),
      scope,
      targetId: scope === 'target' ? String(input.targetId || '').trim() : null,
      actorId: scope === 'actor' ? String(input.actorId || '').trim() : null,
      active: true,
      createdBy: actor,
      createdAt: new Date().toISOString(),
      expiresAt: input.expiresAt ? new Date(input.expiresAt).toISOString() : null,
      releasedAt: null,
      releasedBy: null
    };
    this.state.legalHolds.unshift(hold);
    this.save();
    return hold;
  }

  releaseLegalHold(id, actor = 'admin') {
    const hold = this.state.legalHolds.find((h) => h.id === id);
    if (!hold) return null;
    hold.active = false;
    hold.releasedAt = new Date().toISOString();
    hold.releasedBy = actor;
    this.save();
    return hold;
  }

  deleteLegalHold(id) {
    const idx = this.state.legalHolds.findIndex((h) => h.id === id);
    if (idx === -1) return false;
    this.state.legalHolds.splice(idx, 1);
    this.save();
    return true;
  }

  // ---- SIEM Streams & Deliveries ----
  listSiemStreams() {
    return this.state.siemStreams;
  }

  findSiemStreamById(id) {
    return this.state.siemStreams.find((s) => s.id === id) || null;
  }

  createSiemStream(input = {}) {
    const name = String(input.name || '').trim();
    if (!name) throw new Error('SIEM stream name is required');
    const format = VALID_SIEM_FORMATS.has(String(input.format || 'json').toLowerCase())
      ? String(input.format || 'json').toLowerCase()
      : 'json';
    const minSeverity = VALID_SEVERITIES.has(String(input.minSeverity || 'info').toLowerCase())
      ? String(input.minSeverity || 'info').toLowerCase()
      : 'info';
    const stream = {
      id: makeId('siem'),
      name,
      url: String(input.url || '').trim(),
      format,
      tenantId: input.tenantId ? String(input.tenantId).trim() : '*',
      minSeverity,
      actionPrefixes: Array.isArray(input.actionPrefixes)
        ? input.actionPrefixes.map((s) => String(s).trim()).filter(Boolean)
        : ['*'],
      enabled: input.enabled !== false,
      secret: input.secret || `alsec_${crypto.randomBytes(20).toString('hex')}`,
      previousSecret: null,
      previousSecretExpiresAt: null,
      createdAt: new Date().toISOString()
    };
    this.state.siemStreams.push(stream);
    this.save();
    return stream;
  }

  updateSiemStream(id, patch = {}) {
    const s = this.findSiemStreamById(id);
    if (!s) return null;
    if (patch.name !== undefined && String(patch.name).trim()) s.name = String(patch.name).trim();
    if (patch.enabled !== undefined) s.enabled = Boolean(patch.enabled);
    if (patch.minSeverity && VALID_SEVERITIES.has(patch.minSeverity)) s.minSeverity = patch.minSeverity;
    if (patch.format && VALID_SIEM_FORMATS.has(patch.format)) s.format = patch.format;
    if (Array.isArray(patch.actionPrefixes)) s.actionPrefixes = patch.actionPrefixes;
    this.save();
    return s;
  }

  rotateSiemSecret(id, graceHours = 24) {
    const s = this.findSiemStreamById(id);
    if (!s) return null;
    s.previousSecret = s.secret;
    s.previousSecretExpiresAt = new Date(Date.now() + Math.max(1, Number(graceHours) || 24) * 3600_000).toISOString();
    s.secret = `alsec_${crypto.randomBytes(20).toString('hex')}`;
    this.save();
    return s;
  }

  deleteSiemStream(id) {
    const idx = this.state.siemStreams.findIndex((s) => s.id === id);
    if (idx === -1) return false;
    this.state.siemStreams.splice(idx, 1);
    this.save();
    return true;
  }

  recordSiemDelivery(entry) {
    const rec = {
      id: makeId('del'),
      deliveredAt: new Date().toISOString(),
      ...entry
    };
    this.state.siemDeliveries.unshift(rec);
    if (this.state.siemDeliveries.length > 500) {
      this.state.siemDeliveries.length = 500;
    }
    this.save();
    return rec;
  }

  listSiemDeliveries(limit = 80) {
    return this.state.siemDeliveries.slice(0, limit);
  }

  // ---- Scoped API Tokens ----
  listTokens() {
    return this.state.tokens.map(({ hash, ...safe }) => safe);
  }

  createToken(input = {}) {
    const name = String(input.name || '').trim();
    if (!name) throw new Error('Token name is required');
    const scopes = Array.isArray(input.scopes)
      ? input.scopes.filter((s) => VALID_SCOPES.has(s))
      : ['read'];
    if (scopes.length === 0) throw new Error('At least one valid scope (read, ingest, export, manage, admin) is required');

    const plaintext = generateToken('al_tok_');
    const record = {
      id: makeId('tok'),
      name,
      prefix: `${plaintext.slice(0, 14)}...`,
      hash: hashToken(plaintext),
      scopes,
      tenantId: input.tenantId ? String(input.tenantId).trim() : '*',
      createdAt: new Date().toISOString(),
      expiresAt: input.expiresAt ? new Date(input.expiresAt).toISOString() : null,
      revokedAt: null,
      usageCount: 0,
      lastUsedAt: null
    };
    this.state.tokens.unshift(record);
    this.save();
    const { hash, ...safe } = record;
    return { token: plaintext, record: safe };
  }

  findTokenByHash(tokenHash) {
    return this.state.tokens.find((t) => t.hash === tokenHash) || null;
  }

  touchTokenUsage(id) {
    const tok = this.state.tokens.find((t) => t.id === id);
    if (tok) {
      tok.usageCount = (tok.usageCount || 0) + 1;
      tok.lastUsedAt = new Date().toISOString();
    }
  }

  revokeToken(id) {
    const tok = this.state.tokens.find((t) => t.id === id);
    if (!tok) return null;
    tok.revokedAt = new Date().toISOString();
    this.save();
    const { hash, ...safe } = tok;
    return safe;
  }

  // ---- Overview KPIs ----
  computeOverviewMetrics(scopeTenantId = '*') {
    const tenants = scopeTenantId === '*'
      ? this.state.tenants
      : this.state.tenants.filter((t) => t.id === scopeTenantId);

    let totalEvents = 0;
    let totalRedactions = 0;
    let criticalOrHigh = 0;
    let validChains = 0;
    const categoryCounts = {};
    const severityCounts = { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
    const tenantHealth = [];

    for (const t of tenants) {
      const events = this.state.eventsByTenant[t.id] || [];
      totalEvents += events.length;
      const check = verifyTenantChain(events, t.chainBasePrevHash || null);
      if (check.valid) validChains += 1;

      let tenantRedactions = 0;
      for (const ev of events) {
        tenantRedactions += ev.redactedFields?.length || 0;
        if (ev.severity === 'high' || ev.severity === 'critical') criticalOrHigh += 1;
        categoryCounts[ev.category] = (categoryCounts[ev.category] || 0) + 1;
        if (severityCounts[ev.severity] !== undefined) severityCounts[ev.severity] += 1;
      }
      totalRedactions += tenantRedactions;

      const cps = this.listCheckpoints(t.id);
      const activeHolds = this.listLegalHolds({ tenantId: t.id }).filter((h) => h.active).length;

      tenantHealth.push({
        tenantId: t.id,
        name: t.name,
        plan: t.plan,
        retentionDays: t.retentionDays,
        eventCount: events.length,
        chainValid: check.valid,
        headHash: check.headHash,
        latestMerkleRoot: cps[0]?.merkleRoot || null,
        checkpointCount: cps.length,
        activeLegalHolds: activeHolds,
        redactedFields: tenantRedactions
      });
    }

    const activeLegalHolds = this.state.legalHolds.filter(
      (h) => h.active && (scopeTenantId === '*' || h.tenantId === scopeTenantId)
    ).length;

    return {
      totalTenants: tenants.length,
      validChains,
      allChainsValid: validChains === tenants.length,
      totalEvents,
      totalRedactions,
      criticalOrHigh,
      totalCheckpoints: this.listCheckpoints(scopeTenantId).length,
      activeLegalHolds,
      activeSiemStreams: this.state.siemStreams.filter((s) => s.enabled).length,
      categoryCounts,
      severityCounts,
      tenantHealth
    };
  }
}
