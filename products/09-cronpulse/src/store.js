import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createAuditEntry } from './audit-chain.js';
import { computeNextExpectedAt, parseCron, isValidTimezone } from './cron-parser.js';
import { generatePingKey, generateRandomToken, sha256Hex, slugify } from './security.js';
import { buildSeedData } from './seed.js';

const MAX_RUNS_TOTAL = 2000;
const MAX_AUDIT_ENTRIES = 1000;
const MAX_DELIVERIES = 500;
const MAX_INCIDENTS = 500;

function clone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

export class CronPulseStore {
  constructor(filePath, { seed = true } = {}) {
    this.filePath = filePath;
    this.state = {
      schemaVersion: 1,
      monitors: [],
      runs: [],
      incidents: [],
      maintenanceWindows: [],
      webhooks: [],
      webhookDeliveries: [],
      tokens: [],
      auditEntries: []
    };
    this._loadOrInit(seed);
  }

  _loadOrInit(seed) {
    if (this.filePath && fs.existsSync(this.filePath)) {
      const raw = fs.readFileSync(this.filePath, 'utf8');
      const parsed = JSON.parse(raw);
      this.state = {
        schemaVersion: parsed.schemaVersion || 1,
        monitors: Array.isArray(parsed.monitors) ? parsed.monitors : [],
        runs: Array.isArray(parsed.runs) ? parsed.runs : [],
        incidents: Array.isArray(parsed.incidents) ? parsed.incidents : [],
        maintenanceWindows: Array.isArray(parsed.maintenanceWindows) ? parsed.maintenanceWindows : [],
        webhooks: Array.isArray(parsed.webhooks) ? parsed.webhooks : [],
        webhookDeliveries: Array.isArray(parsed.webhookDeliveries) ? parsed.webhookDeliveries : [],
        tokens: Array.isArray(parsed.tokens) ? parsed.tokens : [],
        auditEntries: Array.isArray(parsed.auditEntries) ? parsed.auditEntries : []
      };
      return;
    }

    if (seed) {
      const seeded = buildSeedData();
      this.state = seeded;
      this.persist();
    } else if (this.filePath) {
      this.persist();
    }
  }

  persist() {
    if (!this.filePath) return;
    const dir = path.dirname(this.filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmpPath, this.filePath);
  }

  // ---- AUDIT ----
  appendAudit({ actor, action, resourceType, resourceId, summary, metadata = {} }) {
    const prev = this.state.auditEntries[this.state.auditEntries.length - 1] || null;
    const entry = createAuditEntry(prev, { actor, action, resourceType, resourceId, summary, metadata });
    this.state.auditEntries.push(entry);
    if (this.state.auditEntries.length > MAX_AUDIT_ENTRIES) {
      this.state.auditEntries = this.state.auditEntries.slice(-MAX_AUDIT_ENTRIES);
    }
    this.persist();
    return clone(entry);
  }

  listAuditEntries() {
    return clone(this.state.auditEntries);
  }

  // ---- MONITORS ----
  listMonitors({ environment = null, status = null, tag = null, q = null } = {}) {
    return clone(
      this.state.monitors.filter((m) => {
        if (environment && environment !== '*' && m.environment !== environment) return false;
        if (status && (m.paused ? 'paused' : m.status) !== status) return false;
        if (tag && (!Array.isArray(m.tags) || !m.tags.includes(tag))) return false;
        if (q) {
          const needle = String(q).toLowerCase();
          const hay = `${m.name} ${m.slug} ${m.description || ''} ${(m.tags || []).join(' ')}`.toLowerCase();
          if (!hay.includes(needle)) return false;
        }
        return true;
      })
    );
  }

  findMonitorById(id) {
    const m = this.state.monitors.find((x) => x.id === id);
    return m ? clone(m) : null;
  }

  findMonitorBySlug(slug) {
    const m = this.state.monitors.find((x) => x.slug === slug);
    return m ? clone(m) : null;
  }

  findMonitorByPingKey(pingKey) {
    const m = this.state.monitors.find((x) => x.pingKey === pingKey);
    return m ? clone(m) : null;
  }

  createMonitor(input, actor = 'admin') {
    const name = String(input.name || '').trim();
    if (!name) throw new Error('Monitor name is required');

    const scheduleType = input.scheduleType === 'interval' ? 'interval' : 'cron';
    const timezone = String(input.timezone || 'UTC').trim();
    if (!isValidTimezone(timezone)) {
      throw new Error(`Invalid timezone: ${timezone}`);
    }

    let cronExpression = null;
    let intervalSec = null;
    if (scheduleType === 'cron') {
      cronExpression = String(input.cronExpression || '').trim();
      parseCron(cronExpression); // validates syntax
    } else {
      intervalSec = Number(input.intervalSec);
      if (!Number.isFinite(intervalSec) || intervalSec < 5) {
        throw new Error('intervalSec must be a number >= 5');
      }
    }

    let slug = slugify(input.slug || name);
    if (!slug) slug = `job-${crypto.randomBytes(3).toString('hex')}`;
    if (this.state.monitors.some((m) => m.slug === slug)) {
      slug = `${slug}-${crypto.randomBytes(2).toString('hex')}`;
    }

    const nowIso = new Date().toISOString();
    const monitor = {
      id: `mon_${crypto.randomBytes(8).toString('hex')}`,
      name,
      slug,
      description: String(input.description || '').trim(),
      environment: String(input.environment || 'production').trim(),
      tags: Array.isArray(input.tags) ? input.tags.map((t) => String(t).trim()).filter(Boolean) : [],
      scheduleType,
      cronExpression,
      intervalSec,
      timezone,
      gracePeriodSec: Math.max(0, Number(input.gracePeriodSec ?? 120)),
      maxRunDurationSec: Math.max(0, Number(input.maxRunDurationSec ?? 3600)),
      minDurationMs: input.minDurationMs ? Math.max(0, Number(input.minDurationMs)) : null,
      maxDurationMs: input.maxDurationMs ? Math.max(0, Number(input.maxDurationMs)) : null,
      allowOverlap: Boolean(input.allowOverlap),
      failureThreshold: Math.max(1, Number(input.failureThreshold ?? 1)),
      expectedOutputKeyword: String(input.expectedOutputKeyword || '').trim(),
      forbiddenOutputKeyword: String(input.forbiddenOutputKeyword || '').trim(),
      anomalyConfig: {
        enabled: input.anomalyConfig?.enabled !== false,
        minBaselineSamples: Math.max(3, Number(input.anomalyConfig?.minBaselineSamples ?? 5)),
        spikeMultiplier: Math.max(1.2, Number(input.anomalyConfig?.spikeMultiplier ?? 2.5)),
        dropRatio: Math.min(0.8, Math.max(0.05, Number(input.anomalyConfig?.dropRatio ?? 0.25))),
        zScoreThreshold: Math.max(2.0, Number(input.anomalyConfig?.zScoreThreshold ?? 3.0))
      },
      publicVisible: Boolean(input.publicVisible),
      paused: Boolean(input.paused),
      pingKey: generatePingKey(),
      status: input.paused ? 'paused' : 'pending',
      lastPingAt: null,
      lastStartedAt: null,
      lastCompletedAt: null,
      lastDurationMs: null,
      lastExitCode: null,
      activeRunId: null,
      consecutiveFailures: 0,
      baselineStats: { count: 0, minMs: 0, maxMs: 0, meanMs: 0, medianMs: 0, p95Ms: 0, p99Ms: 0, stdDevMs: 0, madMs: 0 },
      nextExpectedAt: null,
      createdAt: nowIso,
      updatedAt: nowIso
    };

    monitor.nextExpectedAt = computeNextExpectedAt(monitor, new Date(nowIso));
    this.state.monitors.push(monitor);
    this.appendAudit({
      actor,
      action: 'monitor.created',
      resourceType: 'monitor',
      resourceId: monitor.id,
      summary: `Created monitor "${monitor.name}" (${scheduleType === 'cron' ? cronExpression : `every ${intervalSec}s`})`
    });
    return clone(monitor);
  }

  updateMonitor(id, patch, actor = 'admin') {
    const idx = this.state.monitors.findIndex((m) => m.id === id);
    if (idx === -1) return null;
    const current = this.state.monitors[idx];

    const next = { ...current };
    if (patch.name !== undefined) {
      const name = String(patch.name).trim();
      if (!name) throw new Error('Monitor name cannot be empty');
      next.name = name;
    }
    if (patch.description !== undefined) next.description = String(patch.description).trim();
    if (patch.environment !== undefined) next.environment = String(patch.environment).trim() || 'production';
    if (patch.tags !== undefined) {
      next.tags = Array.isArray(patch.tags) ? patch.tags.map((t) => String(t).trim()).filter(Boolean) : [];
    }
    if (patch.timezone !== undefined) {
      const tz = String(patch.timezone).trim();
      if (!isValidTimezone(tz)) throw new Error(`Invalid timezone: ${tz}`);
      next.timezone = tz;
    }
    if (patch.scheduleType !== undefined) {
      next.scheduleType = patch.scheduleType === 'interval' ? 'interval' : 'cron';
    }
    if (patch.cronExpression !== undefined && next.scheduleType === 'cron') {
      const expr = String(patch.cronExpression).trim();
      parseCron(expr);
      next.cronExpression = expr;
    }
    if (patch.intervalSec !== undefined && next.scheduleType === 'interval') {
      const sec = Number(patch.intervalSec);
      if (!Number.isFinite(sec) || sec < 5) throw new Error('intervalSec must be >= 5');
      next.intervalSec = sec;
    }
    if (patch.gracePeriodSec !== undefined) next.gracePeriodSec = Math.max(0, Number(patch.gracePeriodSec));
    if (patch.maxRunDurationSec !== undefined) next.maxRunDurationSec = Math.max(0, Number(patch.maxRunDurationSec));
    if (patch.minDurationMs !== undefined) next.minDurationMs = patch.minDurationMs ? Math.max(0, Number(patch.minDurationMs)) : null;
    if (patch.maxDurationMs !== undefined) next.maxDurationMs = patch.maxDurationMs ? Math.max(0, Number(patch.maxDurationMs)) : null;
    if (patch.allowOverlap !== undefined) next.allowOverlap = Boolean(patch.allowOverlap);
    if (patch.failureThreshold !== undefined) next.failureThreshold = Math.max(1, Number(patch.failureThreshold));
    if (patch.expectedOutputKeyword !== undefined) next.expectedOutputKeyword = String(patch.expectedOutputKeyword).trim();
    if (patch.forbiddenOutputKeyword !== undefined) next.forbiddenOutputKeyword = String(patch.forbiddenOutputKeyword).trim();
    if (patch.publicVisible !== undefined) next.publicVisible = Boolean(patch.publicVisible);
    if (patch.anomalyConfig && typeof patch.anomalyConfig === 'object') {
      next.anomalyConfig = { ...next.anomalyConfig, ...patch.anomalyConfig };
    }
    if (patch.nextExpectedAt !== undefined) {
      next.nextExpectedAt = patch.nextExpectedAt;
    } else if (patch.cronExpression !== undefined || patch.intervalSec !== undefined || patch.timezone !== undefined || patch.scheduleType !== undefined) {
      next.nextExpectedAt = computeNextExpectedAt(next, new Date());
    }

    next.updatedAt = new Date().toISOString();
    this.state.monitors[idx] = next;
    this.appendAudit({
      actor,
      action: 'monitor.updated',
      resourceType: 'monitor',
      resourceId: next.id,
      summary: `Updated monitor "${next.name}"`
    });
    return clone(next);
  }

  updateMonitorRuntime(id, runtimePatch) {
    const idx = this.state.monitors.findIndex((m) => m.id === id);
    if (idx === -1) return null;
    this.state.monitors[idx] = {
      ...this.state.monitors[idx],
      ...runtimePatch,
      updatedAt: new Date().toISOString()
    };
    this.persist();
    return clone(this.state.monitors[idx]);
  }

  setMonitorPaused(id, paused, actor = 'admin') {
    const idx = this.state.monitors.findIndex((m) => m.id === id);
    if (idx === -1) return null;
    const mon = this.state.monitors[idx];
    mon.paused = Boolean(paused);
    if (mon.paused) {
      mon.status = 'paused';
    } else {
      mon.status = mon.lastCompletedAt ? 'up' : 'pending';
      mon.nextExpectedAt = computeNextExpectedAt(mon, new Date());
    }
    mon.updatedAt = new Date().toISOString();
    this.appendAudit({
      actor,
      action: paused ? 'monitor.paused' : 'monitor.resumed',
      resourceType: 'monitor',
      resourceId: mon.id,
      summary: `${paused ? 'Paused' : 'Resumed'} monitor "${mon.name}"`
    });
    return clone(mon);
  }

  rotateMonitorPingKey(id, actor = 'admin') {
    const idx = this.state.monitors.findIndex((m) => m.id === id);
    if (idx === -1) return null;
    const mon = this.state.monitors[idx];
    mon.pingKey = generatePingKey();
    mon.updatedAt = new Date().toISOString();
    this.appendAudit({
      actor,
      action: 'monitor.ping_key_rotated',
      resourceType: 'monitor',
      resourceId: mon.id,
      summary: `Rotated ping key for "${mon.name}"`
    });
    return clone(mon);
  }

  deleteMonitor(id, actor = 'admin') {
    const idx = this.state.monitors.findIndex((m) => m.id === id);
    if (idx === -1) return false;
    const [removed] = this.state.monitors.splice(idx, 1);
    this.state.runs = this.state.runs.filter((r) => r.monitorId !== id);
    this.appendAudit({
      actor,
      action: 'monitor.deleted',
      resourceType: 'monitor',
      resourceId: id,
      summary: `Deleted monitor "${removed.name}"`
    });
    return true;
  }

  // ---- RUNS ----
  recordRun(data) {
    const run = {
      id: data.id || `run_${crypto.randomBytes(8).toString('hex')}`,
      monitorId: data.monitorId,
      status: data.status || 'success',
      startedAt: data.startedAt || new Date().toISOString(),
      finishedAt: data.finishedAt ?? null,
      durationMs: data.durationMs ?? null,
      exitCode: data.exitCode ?? null,
      host: String(data.host || '').slice(0, 128),
      output: String(data.output || '').slice(-8192),
      anomalies: Array.isArray(data.anomalies) ? data.anomalies : []
    };
    this.state.runs.unshift(run);
    if (this.state.runs.length > MAX_RUNS_TOTAL) {
      this.state.runs = this.state.runs.slice(0, MAX_RUNS_TOTAL);
    }
    this.persist();
    return clone(run);
  }

  findRunById(runId) {
    const r = this.state.runs.find((x) => x.id === runId);
    return r ? clone(r) : null;
  }

  findActiveRun(monitorId) {
    const r = this.state.runs.find((x) => x.monitorId === monitorId && x.status === 'running');
    return r ? clone(r) : null;
  }

  appendRunOutput(runId, chunk) {
    const r = this.state.runs.find((x) => x.id === runId);
    if (!r) return null;
    const nextText = r.output ? `${r.output}\n${String(chunk || '')}` : String(chunk || '');
    r.output = nextText.slice(-8192);
    this.persist();
    return clone(r);
  }

  finishRun(runId, patch) {
    const r = this.state.runs.find((x) => x.id === runId);
    if (!r) return null;
    Object.assign(r, patch);
    this.persist();
    return clone(r);
  }

  listRunsForMonitor(monitorId, limit = 50) {
    return clone(this.state.runs.filter((r) => r.monitorId === monitorId).slice(0, limit));
  }

  listAllRuns(limit = 100) {
    return clone(this.state.runs.slice(0, limit));
  }

  // ---- INCIDENTS ----
  listIncidents({ status = null, monitorId = null } = {}) {
    return clone(
      this.state.incidents.filter((i) => {
        if (status && i.status !== status) return false;
        if (monitorId && i.monitorId !== monitorId) return false;
        return true;
      })
    );
  }

  findIncidentById(id) {
    const inc = this.state.incidents.find((i) => i.id === id);
    return inc ? clone(inc) : null;
  }

  openOrUpdateIncident({ monitorId, monitorName, environment, type, severity = 'high', summary, details = {}, nowIso = new Date().toISOString() }) {
    const existing = this.state.incidents.find(
      (i) => i.monitorId === monitorId && i.type === type && i.status === 'open'
    );
    if (existing) {
      existing.occurrences = (existing.occurrences || 1) + 1;
      existing.lastSeenAt = nowIso;
      existing.summary = summary;
      existing.details = details;
      this.persist();
      return { ...clone(existing), _isNew: false };
    }

    const inc = {
      id: `inc_${crypto.randomBytes(6).toString('hex')}`,
      monitorId,
      monitorName,
      environment,
      type,
      severity,
      status: 'open',
      acknowledged: false,
      acknowledgedAt: null,
      acknowledgedBy: null,
      summary,
      details,
      occurrences: 1,
      openedAt: nowIso,
      lastSeenAt: nowIso,
      resolvedAt: null,
      resolutionNote: null,
      mttrSec: null
    };
    this.state.incidents.unshift(inc);
    if (this.state.incidents.length > MAX_INCIDENTS) {
      this.state.incidents = this.state.incidents.slice(0, MAX_INCIDENTS);
    }
    this.persist();
    return { ...clone(inc), _isNew: true };
  }

  acknowledgeIncident(id, actor = 'admin') {
    const inc = this.state.incidents.find((i) => i.id === id);
    if (!inc) return null;
    inc.acknowledged = true;
    inc.acknowledgedAt = new Date().toISOString();
    inc.acknowledgedBy = actor;
    this.appendAudit({
      actor,
      action: 'incident.acknowledged',
      resourceType: 'incident',
      resourceId: inc.id,
      summary: `Acknowledged incident ${inc.id} (${inc.type}) on "${inc.monitorName}"`
    });
    return clone(inc);
  }

  resolveIncidentById(id, { actor = 'admin', note = 'Resolved manually', nowIso = new Date().toISOString() } = {}) {
    const inc = this.state.incidents.find((i) => i.id === id);
    if (!inc) return null;
    if (inc.status === 'resolved') return clone(inc);
    inc.status = 'resolved';
    inc.resolvedAt = nowIso;
    inc.resolutionNote = note;
    inc.mttrSec = Math.max(0, Math.round((new Date(nowIso).getTime() - new Date(inc.openedAt).getTime()) / 1000));
    this.appendAudit({
      actor,
      action: 'incident.resolved',
      resourceType: 'incident',
      resourceId: inc.id,
      summary: `Resolved incident ${inc.id} on "${inc.monitorName}" (MTTR ${inc.mttrSec}s)`
    });
    return clone(inc);
  }

  resolveOpenIncidentsForMonitor(monitorId, types, nowIso, resolutionNote) {
    const resolved = [];
    for (const inc of this.state.incidents) {
      if (inc.monitorId === monitorId && inc.status === 'open' && types.includes(inc.type)) {
        inc.status = 'resolved';
        inc.resolvedAt = nowIso;
        inc.resolutionNote = resolutionNote;
        inc.mttrSec = Math.max(0, Math.round((new Date(nowIso).getTime() - new Date(inc.openedAt).getTime()) / 1000));
        resolved.push(clone(inc));
      }
    }
    if (resolved.length > 0) this.persist();
    return resolved;
  }

  // ---- MAINTENANCE WINDOWS ----
  listMaintenanceWindows() {
    return clone(this.state.maintenanceWindows);
  }

  createMaintenanceWindow(input, actor = 'admin') {
    const name = String(input.name || '').trim();
    if (!name) throw new Error('Maintenance window name is required');
    const startsAt = new Date(input.startsAt).toISOString();
    const endsAt = new Date(input.endsAt).toISOString();
    if (new Date(endsAt).getTime() <= new Date(startsAt).getTime()) {
      throw new Error('endsAt must be after startsAt');
    }

    const win = {
      id: `mnt_${crypto.randomBytes(6).toString('hex')}`,
      name,
      reason: String(input.reason || '').trim(),
      scope: ['all', 'environment', 'monitor', 'tag'].includes(input.scope) ? input.scope : 'all',
      environment: String(input.environment || '*'),
      monitorIds: Array.isArray(input.monitorIds) ? input.monitorIds : [],
      tags: Array.isArray(input.tags) ? input.tags : [],
      startsAt,
      endsAt,
      enabled: input.enabled !== false,
      createdAt: new Date().toISOString()
    };
    this.state.maintenanceWindows.unshift(win);
    this.appendAudit({
      actor,
      action: 'maintenance.created',
      resourceType: 'maintenance',
      resourceId: win.id,
      summary: `Scheduled maintenance window "${win.name}" (${startsAt} -> ${endsAt})`
    });
    return clone(win);
  }

  updateMaintenanceWindow(id, patch, actor = 'admin') {
    const win = this.state.maintenanceWindows.find((w) => w.id === id);
    if (!win) return null;
    if (patch.enabled !== undefined) win.enabled = Boolean(patch.enabled);
    if (patch.name !== undefined) win.name = String(patch.name).trim() || win.name;
    if (patch.reason !== undefined) win.reason = String(patch.reason).trim();
    if (patch.startsAt !== undefined) win.startsAt = new Date(patch.startsAt).toISOString();
    if (patch.endsAt !== undefined) win.endsAt = new Date(patch.endsAt).toISOString();
    this.appendAudit({
      actor,
      action: 'maintenance.updated',
      resourceType: 'maintenance',
      resourceId: win.id,
      summary: `Updated maintenance window "${win.name}"`
    });
    return clone(win);
  }

  deleteMaintenanceWindow(id, actor = 'admin') {
    const idx = this.state.maintenanceWindows.findIndex((w) => w.id === id);
    if (idx === -1) return false;
    const [removed] = this.state.maintenanceWindows.splice(idx, 1);
    this.appendAudit({
      actor,
      action: 'maintenance.deleted',
      resourceType: 'maintenance',
      resourceId: id,
      summary: `Deleted maintenance window "${removed.name}"`
    });
    return true;
  }

  // ---- WEBHOOKS ----
  listWebhooks() {
    return clone(this.state.webhooks);
  }

  findWebhookById(id) {
    const w = this.state.webhooks.find((x) => x.id === id);
    return w ? clone(w) : null;
  }

  createWebhook(input, actor = 'admin') {
    const name = String(input.name || '').trim();
    if (!name) throw new Error('Webhook name is required');
    const secret = String(input.secret || '').trim() || generateRandomToken('whsec_', 20);
    const channel = {
      id: `whk_${crypto.randomBytes(6).toString('hex')}`,
      name,
      url: String(input.url || '').trim(),
      format: input.format === 'slack' ? 'slack' : 'json',
      environment: String(input.environment || '*'),
      events: Array.isArray(input.events) && input.events.length ? input.events : ['incident.opened', 'incident.resolved', 'anomaly.detected'],
      enabled: input.enabled !== false,
      secret,
      previousSecret: null,
      previousSecretExpiresAt: null,
      createdAt: new Date().toISOString()
    };
    this.state.webhooks.unshift(channel);
    this.appendAudit({
      actor,
      action: 'webhook.created',
      resourceType: 'webhook',
      resourceId: channel.id,
      summary: `Added alert webhook channel "${channel.name}"`
    });
    return clone(channel);
  }

  updateWebhook(id, patch, actor = 'admin') {
    const w = this.state.webhooks.find((x) => x.id === id);
    if (!w) return null;
    if (patch.name !== undefined) w.name = String(patch.name).trim() || w.name;
    if (patch.enabled !== undefined) w.enabled = Boolean(patch.enabled);
    if (patch.events !== undefined && Array.isArray(patch.events)) w.events = patch.events;
    if (patch.format !== undefined) w.format = patch.format === 'slack' ? 'slack' : 'json';
    if (patch.environment !== undefined) w.environment = String(patch.environment || '*');
    this.appendAudit({
      actor,
      action: 'webhook.updated',
      resourceType: 'webhook',
      resourceId: w.id,
      summary: `Updated alert webhook "${w.name}"`
    });
    return clone(w);
  }

  rotateWebhookSecret(id, graceHours = 24, actor = 'admin') {
    const w = this.state.webhooks.find((x) => x.id === id);
    if (!w) return null;
    w.previousSecret = w.secret;
    w.previousSecretExpiresAt = new Date(Date.now() + Math.max(1, Number(graceHours) || 24) * 3600_000).toISOString();
    w.secret = generateRandomToken('whsec_', 20);
    this.appendAudit({
      actor,
      action: 'webhook.secret_rotated',
      resourceType: 'webhook',
      resourceId: w.id,
      summary: `Rotated signing secret for webhook "${w.name}" (${graceHours}h dual-secret grace)`
    });
    return clone(w);
  }

  deleteWebhook(id, actor = 'admin') {
    const idx = this.state.webhooks.findIndex((x) => x.id === id);
    if (idx === -1) return false;
    const [removed] = this.state.webhooks.splice(idx, 1);
    this.appendAudit({
      actor,
      action: 'webhook.deleted',
      resourceType: 'webhook',
      resourceId: id,
      summary: `Deleted alert webhook "${removed.name}"`
    });
    return true;
  }

  recordWebhookDelivery(rec) {
    const entry = {
      ...rec,
      deliveredAt: new Date().toISOString()
    };
    this.state.webhookDeliveries.unshift(entry);
    if (this.state.webhookDeliveries.length > MAX_DELIVERIES) {
      this.state.webhookDeliveries = this.state.webhookDeliveries.slice(0, MAX_DELIVERIES);
    }
    this.persist();
    return clone(entry);
  }

  listWebhookDeliveries(limit = 50) {
    return clone(this.state.webhookDeliveries.slice(0, limit));
  }

  // ---- SCOPED API TOKENS ----
  listTokens() {
    return clone(this.state.tokens).map(({ tokenHash, ...safe }) => safe);
  }

  findTokenByHash(hash) {
    const t = this.state.tokens.find((x) => x.tokenHash === hash);
    return t ? clone(t) : null;
  }

  createToken({ name, scopes = ['read'], environment = '*', expiresAt = null }, actor = 'admin') {
    const cleanName = String(name || '').trim();
    if (!cleanName) throw new Error('Token name is required');
    const allowedScopes = ['read', 'ping', 'manage'];
    const filteredScopes = (Array.isArray(scopes) ? scopes : ['read']).filter((s) => allowedScopes.includes(s));
    if (filteredScopes.length === 0) throw new Error('At least one valid scope (read, ping, manage) is required');

    const plaintext = generateRandomToken('cp_tok_', 24);
    const record = {
      id: `tok_${crypto.randomBytes(6).toString('hex')}`,
      name: cleanName,
      prefix: `${plaintext.slice(0, 14)}...`,
      tokenHash: sha256Hex(plaintext),
      scopes: filteredScopes,
      environment: String(environment || '*'),
      createdAt: new Date().toISOString(),
      expiresAt: expiresAt ? new Date(expiresAt).toISOString() : null,
      revokedAt: null,
      lastUsedAt: null,
      usageCount: 0
    };
    this.state.tokens.unshift(record);
    this.appendAudit({
      actor,
      action: 'token.created',
      resourceType: 'token',
      resourceId: record.id,
      summary: `Issued scoped API token "${cleanName}" (scopes: ${filteredScopes.join(',')}, env: ${record.environment})`
    });
    const { tokenHash, ...safe } = record;
    return { token: plaintext, record: clone(safe) };
  }

  recordTokenUsage(id) {
    const t = this.state.tokens.find((x) => x.id === id);
    if (!t) return;
    t.lastUsedAt = new Date().toISOString();
    t.usageCount = (t.usageCount || 0) + 1;
    this.persist();
  }

  revokeToken(id, actor = 'admin') {
    const t = this.state.tokens.find((x) => x.id === id);
    if (!t) return null;
    t.revokedAt = new Date().toISOString();
    this.appendAudit({
      actor,
      action: 'token.revoked',
      resourceType: 'token',
      resourceId: t.id,
      summary: `Revoked API token "${t.name}"`
    });
    const { tokenHash, ...safe } = t;
    return clone(safe);
  }
}
