import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { appendAuditEntry, verifyAuditChain } from './audit-chain.js';
import { exportChecksCsv, exportIncidentsCsv, exportPrometheusMetrics, generateSlaReportHtml } from './exporters.js';
import { sanitizeCustomHeaders, sanitizeHexColor, slugify, validateTargetUrl } from './security.js';
import {
  buildDailyUptimeBars,
  calculateClientSlaReport,
  DEFAULT_CREDIT_TIERS,
  isTimestampInMaintenance
} from './sla-engine.js';

function genId(prefix) {
  return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

function emptyState() {
  return {
    version: 1,
    clients: [],
    monitors: [],
    checks: [],
    incidents: [],
    maintenanceWindows: [],
    alertChannels: [],
    alertDeliveries: [],
    auditLog: []
  };
}

export class SLAPulseStore {
  constructor({ dataFile = null, allowPrivateTargets = false, maxChecksRetained = 2500 } = {}) {
    this.dataFile = dataFile;
    this.allowPrivateTargets = Boolean(allowPrivateTargets);
    this.maxChecksRetained = maxChecksRetained;
    this.state = emptyState();
    if (this.dataFile) {
      this._load();
    }
  }

  _load() {
    try {
      if (fs.existsSync(this.dataFile)) {
        const raw = fs.readFileSync(this.dataFile, 'utf8');
        const parsed = JSON.parse(raw);
        this.state = { ...emptyState(), ...parsed };
      }
    } catch {
      this.state = emptyState();
    }
  }

  save() {
    if (!this.dataFile) return;
    const dir = path.dirname(this.dataFile);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = `${this.dataFile}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmp, this.dataFile);
  }

  _audit(actor, action, resourceType, resourceId, details = {}) {
    appendAuditEntry(this.state.auditLog, { actor, action, resourceType, resourceId, details });
  }

  verifyAuditChain() {
    return verifyAuditChain(this.state.auditLog);
  }

  listAuditLog({ limit = 100 } = {}) {
    const cap = Math.max(1, Math.min(500, Number(limit) || 100));
    return this.state.auditLog.slice(-cap).reverse();
  }

  // ==================== CLIENTS ====================

  listClients() {
    return this.state.clients.map((c) => {
      const monitors = this.state.monitors.filter((m) => m.clientId === c.id);
      const report = this.getClientSlaReport(c.id, { periodDays: 30 });
      return {
        ...c,
        monitorCount: monitors.length,
        monitorsUp: monitors.filter((m) => m.currentStatus === 'UP').length,
        monitorsDown: monitors.filter((m) => m.currentStatus === 'DOWN').length,
        slaSummary: {
          achievedUptimePct: report.achievedUptimePct,
          errorBudgetRemainingPct: report.errorBudgetRemainingPct,
          slaBreached: report.slaBreached,
          creditAmountUsd: report.creditAmountUsd,
          openIncidents: report.openIncidents
        }
      };
    });
  }

  getClient(id) {
    return this.state.clients.find((c) => c.id === id) || null;
  }

  getClientBySlug(slug) {
    return this.state.clients.find((c) => c.slug === slug) || null;
  }

  createClient(input, actor = 'api') {
    const name = String(input.name || '').trim();
    if (!name) {
      throw Object.assign(new Error('Client name is required'), { statusCode: 400, code: 'INVALID_CLIENT' });
    }
    const slug = slugify(input.slug || name);
    if (!slug) {
      throw Object.assign(new Error('Valid client slug is required'), { statusCode: 400, code: 'INVALID_SLUG' });
    }
    if (this.state.clients.some((c) => c.slug === slug)) {
      throw Object.assign(new Error(`Client slug "${slug}" already exists`), { statusCode: 409, code: 'DUPLICATE_SLUG' });
    }

    const slaTargetPct = Number(input.slaTargetPct ?? 99.9);
    if (!Number.isFinite(slaTargetPct) || slaTargetPct < 50 || slaTargetPct > 100) {
      throw Object.assign(new Error('slaTargetPct must be between 50 and 100'), { statusCode: 400, code: 'INVALID_SLA_TARGET' });
    }

    const client = {
      id: input.id || genId('cli'),
      name,
      slug,
      logoText: String(input.logoText || name).trim().slice(0, 60),
      primaryColor: sanitizeHexColor(input.primaryColor, '#2563eb'),
      accentColor: sanitizeHexColor(input.accentColor, '#0ea5e9'),
      customDomainHint: String(input.customDomainHint || `status.${slug}.com`).trim().slice(0, 120),
      supportEmail: String(input.supportEmail || `support@${slug}.com`).trim().slice(0, 120),
      retainerMonthlyUsd: Math.max(0, Number(input.retainerMonthlyUsd ?? 0)),
      slaTargetPct,
      creditTiers: Array.isArray(input.creditTiers) && input.creditTiers.length > 0
        ? input.creditTiers.map((t) => ({
            belowPct: Number(t.belowPct),
            creditPct: Number(t.creditPct),
            label: String(t.label || `Uptime < ${t.belowPct}%`)
          }))
        : DEFAULT_CREDIT_TIERS.map((t) => ({ ...t })),
      internalNotes: String(input.internalNotes || '').slice(0, 1000),
      publicStatusEnabled: input.publicStatusEnabled !== false,
      createdAt: new Date().toISOString()
    };

    this.state.clients.push(client);
    this._audit(actor, 'CLIENT_CREATED', 'client', client.id, { slug: client.slug, slaTargetPct: client.slaTargetPct });
    this.save();
    return client;
  }

  updateClient(id, patch, actor = 'api') {
    const client = this.getClient(id);
    if (!client) {
      throw Object.assign(new Error('Client not found'), { statusCode: 404, code: 'CLIENT_NOT_FOUND' });
    }
    if (patch.name !== undefined) client.name = String(patch.name).trim() || client.name;
    if (patch.logoText !== undefined) client.logoText = String(patch.logoText).trim().slice(0, 60);
    if (patch.primaryColor !== undefined) client.primaryColor = sanitizeHexColor(patch.primaryColor, client.primaryColor);
    if (patch.accentColor !== undefined) client.accentColor = sanitizeHexColor(patch.accentColor, client.accentColor);
    if (patch.customDomainHint !== undefined) client.customDomainHint = String(patch.customDomainHint).trim().slice(0, 120);
    if (patch.supportEmail !== undefined) client.supportEmail = String(patch.supportEmail).trim().slice(0, 120);
    if (patch.retainerMonthlyUsd !== undefined) client.retainerMonthlyUsd = Math.max(0, Number(patch.retainerMonthlyUsd) || 0);
    if (patch.slaTargetPct !== undefined) {
      const val = Number(patch.slaTargetPct);
      if (Number.isFinite(val) && val >= 50 && val <= 100) client.slaTargetPct = val;
    }
    if (Array.isArray(patch.creditTiers) && patch.creditTiers.length > 0) {
      client.creditTiers = patch.creditTiers.map((t) => ({
        belowPct: Number(t.belowPct),
        creditPct: Number(t.creditPct),
        label: String(t.label || `Uptime < ${t.belowPct}%`)
      }));
    }
    if (patch.internalNotes !== undefined) client.internalNotes = String(patch.internalNotes).slice(0, 1000);
    if (patch.publicStatusEnabled !== undefined) client.publicStatusEnabled = Boolean(patch.publicStatusEnabled);
    client.updatedAt = new Date().toISOString();

    this._audit(actor, 'CLIENT_UPDATED', 'client', client.id, { slaTargetPct: client.slaTargetPct });
    this.save();
    return client;
  }

  // ==================== MONITORS ====================

  listMonitors({ clientId = null, status = null, type = null } = {}) {
    return this.state.monitors.filter((m) => {
      if (clientId && m.clientId !== clientId) return false;
      if (status && m.currentStatus !== status) return false;
      if (type && m.type !== type) return false;
      return true;
    });
  }

  getMonitor(id) {
    return this.state.monitors.find((m) => m.id === id) || null;
  }

  getMonitorByHeartbeatToken(token) {
    return this.state.monitors.find((m) => m.type === 'HEARTBEAT' && m.heartbeatToken === token) || null;
  }

  createMonitor(input, actor = 'api') {
    const client = this.getClient(input.clientId);
    if (!client) {
      throw Object.assign(new Error('Valid clientId is required'), { statusCode: 400, code: 'CLIENT_NOT_FOUND' });
    }
    const name = String(input.name || '').trim();
    if (!name) {
      throw Object.assign(new Error('Monitor name is required'), { statusCode: 400, code: 'INVALID_MONITOR' });
    }

    const type = String(input.type || 'HTTP').toUpperCase();
    if (!['HTTP', 'SSL', 'HEARTBEAT'].includes(type)) {
      throw Object.assign(new Error('Monitor type must be HTTP, SSL, or HEARTBEAT'), { statusCode: 400, code: 'INVALID_TYPE' });
    }

    let safeUrl = null;
    if (type !== 'HEARTBEAT') {
      safeUrl = validateTargetUrl(input.url, { allowPrivateTargets: this.allowPrivateTargets });
    }

    const monitor = {
      id: input.id || genId('mon'),
      clientId: client.id,
      name,
      group: String(input.group || 'Core Services').trim().slice(0, 60),
      type,
      url: safeUrl,
      method: String(input.method || 'GET').toUpperCase(),
      headers: sanitizeCustomHeaders(input.headers),
      expectedStatusCodes: Array.isArray(input.expectedStatusCodes) && input.expectedStatusCodes.length > 0
        ? input.expectedStatusCodes.map(Number)
        : [200],
      expectedKeyword: input.expectedKeyword ? String(input.expectedKeyword).slice(0, 200) : null,
      jsonAssertion: input.jsonAssertion && input.jsonAssertion.path
        ? { path: String(input.jsonAssertion.path), equals: String(input.jsonAssertion.equals) }
        : null,
      checkSsl: type === 'SSL' || Boolean(input.checkSsl),
      sslWarnDays: Math.max(1, Number(input.sslWarnDays ?? 14)),
      intervalSec: Math.max(10, Number(input.intervalSec ?? 60)),
      timeoutMs: Math.max(500, Math.min(30000, Number(input.timeoutMs ?? 8000))),
      degradedThresholdMs: Number(input.degradedThresholdMs ?? 1500),
      failureThreshold: Math.max(1, Math.min(10, Number(input.failureThreshold ?? 2))),
      // Heartbeat-specific fields
      heartbeatToken: type === 'HEARTBEAT' ? (input.heartbeatToken || `hb_${crypto.randomBytes(12).toString('hex')}`) : null,
      expectedIntervalSec: type === 'HEARTBEAT' ? Math.max(10, Number(input.expectedIntervalSec ?? 300)) : null,
      graceSec: type === 'HEARTBEAT' ? Math.max(0, Number(input.graceSec ?? 60)) : null,
      lastHeartbeatAt: null,
      paused: Boolean(input.paused),
      currentStatus: input.currentStatus || 'UP',
      consecutiveFailures: 0,
      lastCheckedAt: null,
      lastLatencyMs: null,
      lastStatusCode: null,
      lastError: null,
      sslDaysRemaining: input.sslDaysRemaining ?? null,
      sslValidTo: input.sslValidTo ?? null,
      sslIssuer: input.sslIssuer ?? null,
      createdAt: new Date().toISOString()
    };

    this.state.monitors.push(monitor);
    this._audit(actor, 'MONITOR_CREATED', 'monitor', monitor.id, { clientId: client.id, type, url: safeUrl });
    this.save();
    return monitor;
  }

  updateMonitor(id, patch, actor = 'api') {
    const mon = this.getMonitor(id);
    if (!mon) {
      throw Object.assign(new Error('Monitor not found'), { statusCode: 404, code: 'MONITOR_NOT_FOUND' });
    }
    if (patch.name !== undefined) mon.name = String(patch.name).trim() || mon.name;
    if (patch.group !== undefined) mon.group = String(patch.group).trim().slice(0, 60);
    if (patch.url !== undefined && mon.type !== 'HEARTBEAT') {
      mon.url = validateTargetUrl(patch.url, { allowPrivateTargets: this.allowPrivateTargets });
    }
    if (patch.paused !== undefined) mon.paused = Boolean(patch.paused);
    if (patch.intervalSec !== undefined) mon.intervalSec = Math.max(10, Number(patch.intervalSec) || mon.intervalSec);
    if (patch.failureThreshold !== undefined) mon.failureThreshold = Math.max(1, Math.min(10, Number(patch.failureThreshold) || 2));
    if (patch.degradedThresholdMs !== undefined) mon.degradedThresholdMs = Number(patch.degradedThresholdMs) || 1500;
    if (patch.expectedKeyword !== undefined) mon.expectedKeyword = patch.expectedKeyword ? String(patch.expectedKeyword) : null;
    if (patch.headers !== undefined) mon.headers = sanitizeCustomHeaders(patch.headers);
    mon.updatedAt = new Date().toISOString();

    this._audit(actor, 'MONITOR_UPDATED', 'monitor', mon.id, { paused: mon.paused });
    this.save();
    return mon;
  }

  deleteMonitor(id, actor = 'api') {
    const idx = this.state.monitors.findIndex((m) => m.id === id);
    if (idx === -1) {
      throw Object.assign(new Error('Monitor not found'), { statusCode: 404, code: 'MONITOR_NOT_FOUND' });
    }
    const [removed] = this.state.monitors.splice(idx, 1);
    this._audit(actor, 'MONITOR_DELETED', 'monitor', id, { name: removed.name });
    this.save();
    return { deleted: true, id };
  }

  recordHeartbeat(token, metadata = {}) {
    const mon = this.getMonitorByHeartbeatToken(token);
    if (!mon) {
      throw Object.assign(new Error('Heartbeat token not found'), { statusCode: 404, code: 'HEARTBEAT_NOT_FOUND' });
    }
    const nowIso = new Date().toISOString();
    mon.lastHeartbeatAt = nowIso;
    mon.lastCheckedAt = nowIso;
    mon.currentStatus = 'UP';
    mon.consecutiveFailures = 0;
    mon.lastError = null;
    mon.lastStatusCode = 200;
    mon.lastLatencyMs = Number(metadata.durationMs) || 0;

    const check = this.recordCheckResult({
      monitorId: mon.id,
      checkedAt: nowIso,
      status: 'UP',
      statusCode: 200,
      latencyMs: mon.lastLatencyMs,
      ssl: null,
      error: null
    });
    return { monitor: mon, check };
  }

  recordCheckResult(result) {
    const entry = {
      id: genId('chk'),
      monitorId: result.monitorId,
      checkedAt: result.checkedAt || new Date().toISOString(),
      status: result.status,
      statusCode: result.statusCode ?? 0,
      latencyMs: Number(result.latencyMs) || 0,
      ssl: result.ssl || null,
      error: result.error || null
    };
    this.state.checks.push(entry);
    if (this.state.checks.length > this.maxChecksRetained) {
      this.state.checks.splice(0, this.state.checks.length - this.maxChecksRetained);
    }

    const mon = this.getMonitor(result.monitorId);
    if (mon) {
      mon.lastCheckedAt = entry.checkedAt;
      mon.lastLatencyMs = entry.latencyMs;
      mon.lastStatusCode = entry.statusCode;
      mon.lastError = entry.error;
      if (entry.ssl) {
        mon.sslDaysRemaining = entry.ssl.daysRemaining ?? mon.sslDaysRemaining;
        mon.sslValidTo = entry.ssl.validTo ?? mon.sslValidTo;
        mon.sslIssuer = entry.ssl.issuer ?? mon.sslIssuer;
      }
      if (entry.status === 'DOWN') {
        mon.consecutiveFailures = (mon.consecutiveFailures || 0) + 1;
        if (mon.consecutiveFailures >= (mon.failureThreshold || 2)) {
          mon.currentStatus = 'DOWN';
        }
      } else {
        mon.consecutiveFailures = 0;
        mon.currentStatus = entry.status;
      }
    }

    this.save();
    return entry;
  }

  listChecks({ monitorId = null, clientId = null, status = null, limit = 100 } = {}) {
    const cap = Math.max(1, Math.min(500, Number(limit) || 100));
    const allowedMonitors = clientId
      ? new Set(this.state.monitors.filter((m) => m.clientId === clientId).map((m) => m.id))
      : null;

    const filtered = this.state.checks.filter((c) => {
      if (monitorId && c.monitorId !== monitorId) return false;
      if (allowedMonitors && !allowedMonitors.has(c.monitorId)) return false;
      if (status && c.status !== status) return false;
      return true;
    });
    return filtered.slice(-cap).reverse();
  }

  // ==================== INCIDENTS ====================

  listIncidents({ clientId = null, monitorId = null, status = null } = {}) {
    return this.state.incidents
      .filter((i) => {
        if (clientId && i.clientId !== clientId) return false;
        if (monitorId && i.monitorId !== monitorId) return false;
        if (status && i.status !== status) return false;
        return true;
      })
      .sort((a, b) => Date.parse(b.startedAt) - Date.parse(a.startedAt));
  }

  getIncident(id) {
    return this.state.incidents.find((i) => i.id === id) || null;
  }

  findOpenIncidentForMonitor(monitorId) {
    return this.state.incidents.find((i) => i.monitorId === monitorId && i.status !== 'RESOLVED') || null;
  }

  createIncident(input, actor = 'api') {
    const client = this.getClient(input.clientId);
    if (!client) {
      throw Object.assign(new Error('Valid clientId is required'), { statusCode: 400, code: 'CLIENT_NOT_FOUND' });
    }
    const title = String(input.title || '').trim();
    if (!title) {
      throw Object.assign(new Error('Incident title is required'), { statusCode: 400, code: 'INVALID_INCIDENT' });
    }
    const nowIso = input.startedAt || new Date().toISOString();
    const status = String(input.status || 'INVESTIGATING').toUpperCase();
    const impact = String(input.impact || 'MAJOR').toUpperCase();

    const incident = {
      id: input.id || genId('inc'),
      clientId: client.id,
      monitorId: input.monitorId || null,
      title,
      status,
      impact,
      excludedFromSla: Boolean(input.excludedFromSla),
      autoDetected: Boolean(input.autoDetected),
      startedAt: nowIso,
      resolvedAt: status === 'RESOLVED' ? (input.resolvedAt || nowIso) : null,
      updates: [
        {
          id: genId('upd'),
          status,
          message: String(input.message || 'Incident detected and investigation initiated.'),
          createdAt: nowIso,
          actor
        }
      ]
    };

    this.state.incidents.push(incident);
    this._audit(actor, 'INCIDENT_OPENED', 'incident', incident.id, { clientId: client.id, impact, title });
    this.save();
    return incident;
  }

  addIncidentUpdate(id, { status, message, excludedFromSla }, actor = 'api') {
    const inc = this.getIncident(id);
    if (!inc) {
      throw Object.assign(new Error('Incident not found'), { statusCode: 404, code: 'INCIDENT_NOT_FOUND' });
    }
    const nextStatus = status ? String(status).toUpperCase() : inc.status;
    if (!['INVESTIGATING', 'IDENTIFIED', 'MONITORING', 'RESOLVED'].includes(nextStatus)) {
      throw Object.assign(new Error('Invalid incident status'), { statusCode: 400, code: 'INVALID_STATUS' });
    }
    const nowIso = new Date().toISOString();
    inc.status = nextStatus;
    if (nextStatus === 'RESOLVED' && !inc.resolvedAt) {
      inc.resolvedAt = nowIso;
    }
    if (excludedFromSla !== undefined) {
      inc.excludedFromSla = Boolean(excludedFromSla);
    }
    inc.updates.push({
      id: genId('upd'),
      status: nextStatus,
      message: String(message || `Status updated to ${nextStatus}`).trim(),
      createdAt: nowIso,
      actor
    });

    this._audit(actor, nextStatus === 'RESOLVED' ? 'INCIDENT_RESOLVED' : 'INCIDENT_UPDATED', 'incident', inc.id, { status: nextStatus });
    this.save();
    return inc;
  }

  // ==================== MAINTENANCE WINDOWS ====================

  listMaintenanceWindows({ clientId = null } = {}) {
    return this.state.maintenanceWindows
      .filter((w) => !clientId || w.clientId === clientId)
      .sort((a, b) => Date.parse(b.startsAt) - Date.parse(a.startsAt));
  }

  createMaintenanceWindow(input, actor = 'api') {
    const client = this.getClient(input.clientId);
    if (!client) {
      throw Object.assign(new Error('Valid clientId is required'), { statusCode: 400, code: 'CLIENT_NOT_FOUND' });
    }
    const title = String(input.title || '').trim();
    if (!title) {
      throw Object.assign(new Error('Maintenance title is required'), { statusCode: 400, code: 'INVALID_MAINTENANCE' });
    }
    const startsMs = Date.parse(input.startsAt);
    const endsMs = Date.parse(input.endsAt);
    if (!Number.isFinite(startsMs) || !Number.isFinite(endsMs) || endsMs <= startsMs) {
      throw Object.assign(new Error('endsAt must be a valid ISO timestamp after startsAt'), { statusCode: 400, code: 'INVALID_WINDOW' });
    }

    const win = {
      id: input.id || genId('mnt'),
      clientId: client.id,
      monitorIds: Array.isArray(input.monitorIds) ? input.monitorIds : [],
      title,
      description: String(input.description || '').slice(0, 500),
      startsAt: new Date(startsMs).toISOString(),
      endsAt: new Date(endsMs).toISOString(),
      status: 'SCHEDULED',
      createdAt: new Date().toISOString()
    };

    this.state.maintenanceWindows.push(win);
    this._audit(actor, 'MAINTENANCE_SCHEDULED', 'maintenance', win.id, { clientId: client.id, startsAt: win.startsAt, endsAt: win.endsAt });
    this.save();
    return win;
  }

  isMonitorInMaintenance(monitorId, nowMs = Date.now()) {
    const mon = this.getMonitor(monitorId);
    if (!mon) return false;
    const wins = this.state.maintenanceWindows.filter((w) => w.clientId === mon.clientId);
    return isTimestampInMaintenance(nowMs, wins, monitorId);
  }

  // ==================== ALERT CHANNELS ====================

  listAlertChannels({ clientId = null, includeSecret = false } = {}) {
    return this.state.alertChannels
      .filter((ch) => !clientId || !ch.clientId || ch.clientId === clientId)
      .map((ch) => (includeSecret ? { ...ch } : { ...ch, secret: ch.secret ? `${ch.secret.slice(0, 6)}••••` : null }));
  }

  createAlertChannel(input, actor = 'api') {
    const name = String(input.name || '').trim();
    if (!name) {
      throw Object.assign(new Error('Alert channel name is required'), { statusCode: 400, code: 'INVALID_CHANNEL' });
    }
    const safeUrl = validateTargetUrl(input.url, { allowPrivateTargets: this.allowPrivateTargets });
    const channel = {
      id: input.id || genId('alt'),
      clientId: input.clientId || null,
      name,
      url: safeUrl,
      secret: String(input.secret || `slap_whsec_${crypto.randomBytes(16).toString('hex')}`),
      events: Array.isArray(input.events) && input.events.length > 0
        ? input.events
        : ['incident.opened', 'incident.resolved', 'ssl.expiring', 'sla.budget_warning', 'heartbeat.missed'],
      enabled: input.enabled !== false,
      createdAt: new Date().toISOString()
    };
    this.state.alertChannels.push(channel);
    this._audit(actor, 'ALERT_CHANNEL_CREATED', 'alert_channel', channel.id, { name, url: safeUrl });
    this.save();
    return { ...channel, secret: `${channel.secret.slice(0, 6)}••••`, rawSecret: channel.secret };
  }

  recordAlertDelivery(delivery) {
    this.state.alertDeliveries.push({
      id: genId('adlv'),
      sentAt: new Date().toISOString(),
      ...delivery
    });
    if (this.state.alertDeliveries.length > 500) {
      this.state.alertDeliveries.splice(0, this.state.alertDeliveries.length - 500);
    }
    this.save();
  }

  listAlertDeliveries(limit = 50) {
    return this.state.alertDeliveries.slice(-Math.max(1, Number(limit) || 50)).reverse();
  }

  // ==================== SLA, OVERVIEW & PUBLIC WHITE-LABEL STATUS ====================

  getClientSlaReport(clientId, { periodDays = 30, nowMs = Date.now() } = {}) {
    const client = this.getClient(clientId);
    if (!client) {
      throw Object.assign(new Error('Client not found'), { statusCode: 404, code: 'CLIENT_NOT_FOUND' });
    }
    const monitors = this.listMonitors({ clientId: client.id });
    const incidents = this.listIncidents({ clientId: client.id });
    const maintenanceWindows = this.listMaintenanceWindows({ clientId: client.id });
    return calculateClientSlaReport({
      client,
      monitors,
      checks: this.state.checks,
      incidents,
      maintenanceWindows,
      periodDays,
      nowMs
    });
  }

  getClientSlaReportHtml(clientId, { periodDays = 30 } = {}) {
    const client = this.getClient(clientId);
    if (!client) {
      throw Object.assign(new Error('Client not found'), { statusCode: 404, code: 'CLIENT_NOT_FOUND' });
    }
    const report = this.getClientSlaReport(clientId, { periodDays });
    const monitors = this.listMonitors({ clientId });
    const incidents = this.listIncidents({ clientId });
    const maintenanceWindows = this.listMaintenanceWindows({ clientId });
    return generateSlaReportHtml({ client, report, monitors, incidents, maintenanceWindows });
  }

  /**
   * Builds ZERO-LEAKAGE public white-label status payload for /api/public/status/:slug.
   * Explicitly excludes retainerMonthlyUsd, creditAmountUsd, internalNotes, headers, heartbeatTokens, and alert secrets.
   */
  getPublicStatusBySlug(slug, { nowMs = Date.now() } = {}) {
    const client = this.getClientBySlug(slug);
    if (!client || !client.publicStatusEnabled) return null;

    const monitors = this.listMonitors({ clientId: client.id });
    const incidents = this.listIncidents({ clientId: client.id });
    const maintenanceWindows = this.listMaintenanceWindows({ clientId: client.id });
    const sla = this.getClientSlaReport(client.id, { periodDays: 30, nowMs });

    const activeMaint = maintenanceWindows.filter((w) => {
      if (w.status === 'CANCELLED') return false;
      const s = Date.parse(w.startsAt);
      const e = Date.parse(w.endsAt);
      return nowMs >= s && nowMs <= e;
    });

    const anyDown = monitors.some((m) => m.currentStatus === 'DOWN');
    const anyDegraded = monitors.some((m) => m.currentStatus === 'DEGRADED');
    let overallStatus = 'OPERATIONAL';
    let overallMessage = 'All Systems Operational';
    if (anyDown) {
      overallStatus = 'OUTAGE';
      overallMessage = 'Major Service Disruption Detected';
    } else if (activeMaint.length > 0) {
      overallStatus = 'MAINTENANCE';
      overallMessage = 'Scheduled Maintenance In Progress';
    } else if (anyDegraded) {
      overallStatus = 'DEGRADED';
      overallMessage = 'Degraded System Performance';
    }

    const publicComponents = monitors.map((m) => {
      const bars = buildDailyUptimeBars({ monitor: m, checks: this.state.checks, incidents, days: 30, nowMs });
      const avgUptime = bars.length > 0
        ? Math.round((bars.reduce((acc, b) => acc + b.uptimePct, 0) / bars.length) * 1000) / 1000
        : 100;
      return {
        id: m.id,
        name: m.name,
        group: m.group,
        type: m.type,
        status: m.currentStatus,
        lastLatencyMs: m.lastLatencyMs,
        lastCheckedAt: m.lastCheckedAt,
        sslDaysRemaining: m.sslDaysRemaining,
        uptime30dPct: avgUptime,
        dailyBars: bars
      };
    });

    const publicIncidents = incidents.slice(0, 15).map((inc) => ({
      id: inc.id,
      title: inc.title,
      status: inc.status,
      impact: inc.impact,
      startedAt: inc.startedAt,
      resolvedAt: inc.resolvedAt,
      updates: inc.updates.map((u) => ({
        status: u.status,
        message: u.message,
        createdAt: u.createdAt
      }))
    }));

    const publicMaintenance = maintenanceWindows
      .filter((w) => w.status !== 'CANCELLED' && Date.parse(w.endsAt) >= nowMs - 7 * 24 * 60 * 60 * 1000)
      .map((w) => ({
        id: w.id,
        title: w.title,
        description: w.description,
        startsAt: w.startsAt,
        endsAt: w.endsAt,
        active: nowMs >= Date.parse(w.startsAt) && nowMs <= Date.parse(w.endsAt)
      }));

    return {
      brand: {
        name: client.name,
        slug: client.slug,
        logoText: client.logoText,
        primaryColor: client.primaryColor,
        accentColor: client.accentColor,
        supportEmail: client.supportEmail,
        customDomainHint: client.customDomainHint
      },
      overallStatus,
      overallMessage,
      slaTargetPct: client.slaTargetPct,
      uptime30dPct: sla.achievedUptimePct,
      p95LatencyMs: sla.p95LatencyMs,
      generatedAt: new Date(nowMs).toISOString(),
      components: publicComponents,
      incidents: publicIncidents,
      maintenance: publicMaintenance
    };
  }

  getOverview() {
    const clients = this.listClients();
    const monitors = this.state.monitors;
    const openIncidents = this.state.incidents.filter((i) => i.status !== 'RESOLVED');
    const totalRetainerUsd = clients.reduce((sum, c) => sum + (Number(c.retainerMonthlyUsd) || 0), 0);
    const totalCreditExposureUsd = clients.reduce((sum, c) => sum + (c.slaSummary?.creditAmountUsd || 0), 0);
    const expiringSsl = monitors.filter((m) => m.sslDaysRemaining !== null && m.sslDaysRemaining <= 30);

    return {
      totalClients: clients.length,
      totalMonitors: monitors.length,
      monitorsUp: monitors.filter((m) => m.currentStatus === 'UP').length,
      monitorsDegraded: monitors.filter((m) => m.currentStatus === 'DEGRADED').length,
      monitorsDown: monitors.filter((m) => m.currentStatus === 'DOWN').length,
      openIncidents: openIncidents.length,
      totalChecks: this.state.checks.length,
      expiringSslCount: expiringSsl.length,
      totalRetainerMonthlyUsd: Math.round(totalRetainerUsd * 100) / 100,
      totalCreditExposureUsd: Math.round(totalCreditExposureUsd * 100) / 100,
      auditIntegrity: this.verifyAuditChain(),
      clients
    };
  }

  exportChecksCsv({ clientId = null, monitorId = null } = {}) {
    const checks = this.listChecks({ clientId, monitorId, limit: 500 });
    const monitorMap = new Map(this.state.monitors.map((m) => [m.id, m]));
    return exportChecksCsv(checks, monitorMap);
  }

  exportIncidentsCsv({ clientId = null } = {}) {
    const incidents = this.listIncidents({ clientId });
    const clientMap = new Map(this.state.clients.map((c) => [c.id, c]));
    const monitorMap = new Map(this.state.monitors.map((m) => [m.id, m]));
    return exportIncidentsCsv(incidents, clientMap, monitorMap);
  }

  exportPrometheusMetrics() {
    const reportsByClientId = new Map();
    for (const c of this.state.clients) {
      reportsByClientId.set(c.id, this.getClientSlaReport(c.id, { periodDays: 30 }));
    }
    return exportPrometheusMetrics({
      clients: this.state.clients,
      monitors: this.state.monitors,
      incidents: this.state.incidents,
      reportsByClientId
    });
  }
}
