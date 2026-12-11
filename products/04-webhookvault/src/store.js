import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { generateSigningSecret, maskSecret } from './signer.js';
import { DEFAULT_CIRCUIT_CONFIG, DEFAULT_RETRY_POLICY } from './retry-engine.js';
import { sanitizeCustomHeaders, validateTargetUrl } from './security.js';

function genId(prefix) {
  return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function csvSafeCell(value) {
  const raw = value === null || value === undefined ? '' : String(value);
  // Prevent CSV formula injection (=, +, -, @, tab, CR)
  const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

function computePercentile(sortedNums, p) {
  if (!sortedNums.length) return 0;
  const idx = Math.min(sortedNums.length - 1, Math.max(0, Math.ceil((p / 100) * sortedNums.length) - 1));
  return sortedNums[idx];
}

export class WebhookVaultStore {
  constructor({ dataFile = null, allowPrivateTargets = false } = {}) {
    this.dataFile = dataFile;
    this.allowPrivateTargets = allowPrivateTargets;
    this.state = {
      schemaVersion: 1,
      createdAt: new Date().toISOString(),
      applications: [],
      endpoints: [],
      events: [],
      deliveries: [],
      auditLog: [],
      sandboxSinks: []
    };
    this._load();
  }

  _load() {
    if (!this.dataFile) return;
    try {
      if (fs.existsSync(this.dataFile)) {
        const raw = fs.readFileSync(this.dataFile, 'utf8');
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object') {
          this.state = {
            schemaVersion: parsed.schemaVersion || 1,
            createdAt: parsed.createdAt || new Date().toISOString(),
            applications: Array.isArray(parsed.applications) ? parsed.applications : [],
            endpoints: Array.isArray(parsed.endpoints) ? parsed.endpoints : [],
            events: Array.isArray(parsed.events) ? parsed.events : [],
            deliveries: Array.isArray(parsed.deliveries) ? parsed.deliveries : [],
            auditLog: Array.isArray(parsed.auditLog) ? parsed.auditLog : [],
            sandboxSinks: Array.isArray(parsed.sandboxSinks) ? parsed.sandboxSinks : []
          };
        }
      }
    } catch {
      // Keep clean default state if file is unreadable
    }
  }

  save() {
    if (!this.dataFile) return;
    const dir = path.dirname(this.dataFile);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    const tmpFile = `${this.dataFile}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmpFile, this.dataFile);
  }

  /* ============================
   * Tamper-Evident Audit Ledger
   * ============================ */
  appendAudit({ action, actor = 'system', targetType, targetId, details = {}, timestamp = new Date().toISOString() }) {
    const prev = this.state.auditLog[this.state.auditLog.length - 1];
    const prevHash = prev ? prev.hash : 'GENESIS';
    const seq = this.state.auditLog.length + 1;
    const entryCore = {
      seq,
      id: genId('aud'),
      timestamp,
      action,
      actor,
      targetType,
      targetId,
      details,
      prevHash
    };
    const hash = sha256Hex(JSON.stringify(entryCore));
    const entry = { ...entryCore, hash };
    this.state.auditLog.push(entry);
    this.save();
    return entry;
  }

  verifyAuditChain() {
    let expectedPrev = 'GENESIS';
    for (let i = 0; i < this.state.auditLog.length; i += 1) {
      const item = this.state.auditLog[i];
      if (item.prevHash !== expectedPrev) {
        return { valid: false, checked: i + 1, brokenAtSeq: item.seq, reason: 'PREV_HASH_MISMATCH' };
      }
      const { hash, ...core } = item;
      const computed = sha256Hex(JSON.stringify(core));
      if (computed !== hash) {
        return { valid: false, checked: i + 1, brokenAtSeq: item.seq, reason: 'HASH_TAMPERED' };
      }
      expectedPrev = hash;
    }
    return {
      valid: true,
      checked: this.state.auditLog.length,
      headHash: expectedPrev
    };
  }

  listAuditLog({ limit = 100 } = {}) {
    const n = Math.min(500, Math.max(1, Number(limit) || 100));
    return this.state.auditLog.slice(-n).reverse();
  }

  /* ============================
   * Applications
   * ============================ */
  listApps() {
    return this.state.applications.map((app) => {
      const endpoints = this.state.endpoints.filter((e) => e.appId === app.id);
      const deliveries = this.state.deliveries.filter((d) => d.appId === app.id);
      return {
        ...app,
        endpointCount: endpoints.length,
        dlqCount: deliveries.filter((d) => d.status === 'DLQ').length
      };
    });
  }

  getApp(appId) {
    return this.state.applications.find((a) => a.id === appId) || null;
  }

  createApp({ name, environment = 'production', description = '' }, actor = 'admin') {
    const cleanName = String(name || '').trim();
    if (!cleanName) throw Object.assign(new Error('Application name is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
    const app = {
      id: genId('app'),
      name: cleanName,
      environment: String(environment || 'production').trim(),
      description: String(description || '').trim(),
      createdAt: new Date().toISOString()
    };
    this.state.applications.push(app);
    this.appendAudit({ action: 'APP_CREATED', actor, targetType: 'application', targetId: app.id, details: { name: app.name } });
    return app;
  }

  /* ============================
   * Endpoints & Secret Rotation
   * ============================ */
  sanitizeEndpoint(ep, { includeSecret = false } = {}) {
    const nowMs = Date.now();
    const prevExpiryMs = ep.previousSecretExpiresAt ? Date.parse(ep.previousSecretExpiresAt) : 0;
    const rotationActive = Boolean(ep.previousSecret && prevExpiryMs > nowMs);
    const out = {
      ...ep,
      secretMasked: maskSecret(ep.secret),
      rotationActive,
      previousSecretMasked: rotationActive ? maskSecret(ep.previousSecret) : null
    };
    if (!includeSecret) {
      delete out.secret;
      delete out.previousSecret;
    }
    return out;
  }

  listEndpoints({ appId = null, status = null } = {}) {
    return this.state.endpoints
      .filter((e) => (!appId || e.appId === appId) && (!status || e.status === status))
      .map((e) => this.sanitizeEndpoint(e, { includeSecret: false }));
  }

  getEndpointRaw(endpointId) {
    return this.state.endpoints.find((e) => e.id === endpointId) || null;
  }

  getEndpoint(endpointId, { includeSecret = false } = {}) {
    const ep = this.getEndpointRaw(endpointId);
    return ep ? this.sanitizeEndpoint(ep, { includeSecret }) : null;
  }

  createEndpoint(input, actor = 'admin') {
    const appId = input.appId || this.state.applications[0]?.id;
    if (!appId || !this.getApp(appId)) {
      throw Object.assign(new Error('Valid appId is required'), { statusCode: 400, code: 'APP_NOT_FOUND' });
    }

    const urlCheck = validateTargetUrl(input.url, { allowPrivateTargets: this.allowPrivateTargets });
    if (!urlCheck.valid) {
      throw Object.assign(new Error(urlCheck.reason), { statusCode: 400, code: urlCheck.code });
    }

    const eventTypes = Array.isArray(input.eventTypes) && input.eventTypes.length > 0
      ? input.eventTypes.map((t) => String(t).trim()).filter(Boolean)
      : ['*'];

    const secret = input.secret && typeof input.secret === 'string' && input.secret.trim()
      ? input.secret.trim()
      : generateSigningSecret();

    const retryPolicy = {
      ...DEFAULT_RETRY_POLICY,
      ...(input.retryPolicy || {})
    };
    retryPolicy.maxAttempts = Math.min(20, Math.max(1, Number(retryPolicy.maxAttempts) || DEFAULT_RETRY_POLICY.maxAttempts));
    retryPolicy.baseDelayMs = Math.min(600000, Math.max(50, Number(retryPolicy.baseDelayMs) || DEFAULT_RETRY_POLICY.baseDelayMs));

    const cbIn = input.circuitBreaker || {};
    const circuitBreaker = {
      enabled: cbIn.enabled !== false,
      failureThreshold: Math.min(50, Math.max(1, Number(cbIn.failureThreshold) || DEFAULT_CIRCUIT_CONFIG.failureThreshold)),
      cooldownMs: Math.min(3600000, Math.max(1000, Number(cbIn.cooldownMs) || DEFAULT_CIRCUIT_CONFIG.cooldownMs)),
      state: 'CLOSED',
      consecutiveFailures: 0,
      openedAt: null,
      nextProbeAt: null,
      tripCount: 0,
      lastRecoveredAt: null
    };

    const now = new Date().toISOString();
    const ep = {
      id: genId('ep'),
      appId,
      name: String(input.name || new URL(urlCheck.normalizedUrl).hostname).trim(),
      url: urlCheck.normalizedUrl,
      description: String(input.description || '').trim(),
      status: ['ACTIVE', 'PAUSED', 'DISABLED'].includes(input.status) ? input.status : 'ACTIVE',
      eventTypes,
      secret,
      previousSecret: null,
      previousSecretExpiresAt: null,
      customHeaders: sanitizeCustomHeaders(input.customHeaders),
      timeoutMs: Math.min(30000, Math.max(500, Number(input.timeoutMs) || 8000)),
      rateLimitPerSec: Math.max(0, Number(input.rateLimitPerSec) || 0),
      retryPolicy,
      circuitBreaker,
      payloadFilters: Array.isArray(input.payloadFilters) ? input.payloadFilters : [],
      payloadTransform: input.payloadTransform || { mode: 'passthrough' },
      stats: {
        deliveredCount: 0,
        failedCount: 0,
        dlqCount: 0,
        filteredCount: 0,
        lastDeliveryAt: null,
        recentLatenciesMs: []
      },
      createdAt: now,
      updatedAt: now
    };

    this.state.endpoints.push(ep);
    this.appendAudit({
      action: 'ENDPOINT_CREATED',
      actor,
      targetType: 'endpoint',
      targetId: ep.id,
      details: { appId: ep.appId, url: ep.url, eventTypes: ep.eventTypes }
    });
    return this.sanitizeEndpoint(ep, { includeSecret: true });
  }

  updateEndpoint(endpointId, patch, actor = 'admin') {
    const ep = this.getEndpointRaw(endpointId);
    if (!ep) throw Object.assign(new Error('Endpoint not found'), { statusCode: 404, code: 'ENDPOINT_NOT_FOUND' });

    if (patch.url !== undefined) {
      const urlCheck = validateTargetUrl(patch.url, { allowPrivateTargets: this.allowPrivateTargets });
      if (!urlCheck.valid) {
        throw Object.assign(new Error(urlCheck.reason), { statusCode: 400, code: urlCheck.code });
      }
      ep.url = urlCheck.normalizedUrl;
    }
    if (patch.name !== undefined) ep.name = String(patch.name).trim() || ep.name;
    if (patch.description !== undefined) ep.description = String(patch.description).trim();
    if (patch.status !== undefined && ['ACTIVE', 'PAUSED', 'DISABLED'].includes(patch.status)) {
      ep.status = patch.status;
    }
    if (Array.isArray(patch.eventTypes) && patch.eventTypes.length > 0) {
      ep.eventTypes = patch.eventTypes.map((t) => String(t).trim()).filter(Boolean);
    }
    if (patch.customHeaders !== undefined) ep.customHeaders = sanitizeCustomHeaders(patch.customHeaders);
    if (patch.timeoutMs !== undefined) ep.timeoutMs = Math.min(30000, Math.max(500, Number(patch.timeoutMs) || ep.timeoutMs));
    if (patch.rateLimitPerSec !== undefined) ep.rateLimitPerSec = Math.max(0, Number(patch.rateLimitPerSec) || 0);
    if (patch.retryPolicy && typeof patch.retryPolicy === 'object') {
      ep.retryPolicy = { ...ep.retryPolicy, ...patch.retryPolicy };
    }
    if (patch.circuitBreaker && typeof patch.circuitBreaker === 'object') {
      ep.circuitBreaker = {
        ...ep.circuitBreaker,
        enabled: patch.circuitBreaker.enabled !== undefined ? Boolean(patch.circuitBreaker.enabled) : ep.circuitBreaker.enabled,
        failureThreshold: patch.circuitBreaker.failureThreshold ? Number(patch.circuitBreaker.failureThreshold) : ep.circuitBreaker.failureThreshold,
        cooldownMs: patch.circuitBreaker.cooldownMs ? Number(patch.circuitBreaker.cooldownMs) : ep.circuitBreaker.cooldownMs
      };
    }
    if (Array.isArray(patch.payloadFilters)) ep.payloadFilters = patch.payloadFilters;
    if (patch.payloadTransform && typeof patch.payloadTransform === 'object') ep.payloadTransform = patch.payloadTransform;

    ep.updatedAt = new Date().toISOString();
    this.appendAudit({
      action: 'ENDPOINT_UPDATED',
      actor,
      targetType: 'endpoint',
      targetId: ep.id,
      details: { status: ep.status, url: ep.url, eventTypes: ep.eventTypes }
    });
    return this.sanitizeEndpoint(ep, { includeSecret: false });
  }

  deleteEndpoint(endpointId, actor = 'admin') {
    const idx = this.state.endpoints.findIndex((e) => e.id === endpointId);
    if (idx === -1) throw Object.assign(new Error('Endpoint not found'), { statusCode: 404, code: 'ENDPOINT_NOT_FOUND' });
    const [removed] = this.state.endpoints.splice(idx, 1);
    this.appendAudit({
      action: 'ENDPOINT_DELETED',
      actor,
      targetType: 'endpoint',
      targetId: removed.id,
      details: { url: removed.url }
    });
    return { deleted: true, id: removed.id };
  }

  rotateEndpointSecret(endpointId, { gracePeriodSeconds = 86400 } = {}, actor = 'admin') {
    const ep = this.getEndpointRaw(endpointId);
    if (!ep) throw Object.assign(new Error('Endpoint not found'), { statusCode: 404, code: 'ENDPOINT_NOT_FOUND' });

    const graceSec = Math.min(604800, Math.max(0, Number(gracePeriodSeconds ?? 86400)));
    const newSecret = generateSigningSecret();
    const expiresAt = graceSec > 0 ? new Date(Date.now() + graceSec * 1000).toISOString() : null;

    ep.previousSecret = graceSec > 0 ? ep.secret : null;
    ep.previousSecretExpiresAt = expiresAt;
    ep.secret = newSecret;
    ep.updatedAt = new Date().toISOString();

    this.appendAudit({
      action: 'SECRET_ROTATED',
      actor,
      targetType: 'endpoint',
      targetId: ep.id,
      details: { gracePeriodSeconds: graceSec, previousSecretExpiresAt: expiresAt }
    });
    return this.sanitizeEndpoint(ep, { includeSecret: true });
  }

  revealEndpointSecret(endpointId, actor = 'admin') {
    const ep = this.getEndpointRaw(endpointId);
    if (!ep) throw Object.assign(new Error('Endpoint not found'), { statusCode: 404, code: 'ENDPOINT_NOT_FOUND' });
    this.appendAudit({
      action: 'SECRET_REVEALED',
      actor,
      targetType: 'endpoint',
      targetId: ep.id,
      details: {}
    });
    return {
      endpointId: ep.id,
      secret: ep.secret,
      previousSecret: ep.previousSecret && ep.previousSecretExpiresAt && Date.parse(ep.previousSecretExpiresAt) > Date.now()
        ? ep.previousSecret
        : null,
      previousSecretExpiresAt: ep.previousSecretExpiresAt
    };
  }

  resetCircuitBreaker(endpointId, actor = 'admin') {
    const ep = this.getEndpointRaw(endpointId);
    if (!ep) throw Object.assign(new Error('Endpoint not found'), { statusCode: 404, code: 'ENDPOINT_NOT_FOUND' });

    const prevState = ep.circuitBreaker?.state || 'CLOSED';
    ep.circuitBreaker = {
      ...DEFAULT_CIRCUIT_CONFIG,
      ...(ep.circuitBreaker || {}),
      state: 'CLOSED',
      consecutiveFailures: 0,
      openedAt: null,
      nextProbeAt: null,
      lastRecoveredAt: new Date().toISOString()
    };
    ep.updatedAt = new Date().toISOString();

    // Bring deferred deliveries for this endpoint forward for immediate dispatch
    const nowIso = new Date().toISOString();
    let resumedCount = 0;
    for (const del of this.state.deliveries) {
      if (del.endpointId === ep.id && (del.status === 'RETRYING' || del.status === 'PENDING')) {
        del.nextAttemptAt = nowIso;
        resumedCount += 1;
      }
    }

    this.appendAudit({
      action: 'CIRCUIT_RESET',
      actor,
      targetType: 'endpoint',
      targetId: ep.id,
      details: { prevState, resumedDeliveries: resumedCount }
    });
    return { endpoint: this.sanitizeEndpoint(ep), resumedDeliveries: resumedCount };
  }

  /* ============================
   * Events & Deliveries
   * ============================ */
  findEventByIdempotencyKey(appId, idempotencyKey) {
    if (!idempotencyKey) return null;
    return this.state.events.find((ev) => ev.appId === appId && ev.idempotencyKey === idempotencyKey) || null;
  }

  createEvent({ appId, eventType, payload, idempotencyKey = null }) {
    const resolvedAppId = appId || this.state.applications[0]?.id;
    if (!resolvedAppId || !this.getApp(resolvedAppId)) {
      throw Object.assign(new Error('Valid appId is required'), { statusCode: 400, code: 'APP_NOT_FOUND' });
    }
    const cleanType = String(eventType || '').trim();
    if (!cleanType) {
      throw Object.assign(new Error('eventType is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
    }

    if (idempotencyKey) {
      const existing = this.findEventByIdempotencyKey(resolvedAppId, idempotencyKey);
      if (existing) {
        const deliveries = this.state.deliveries.filter((d) => d.eventId === existing.id);
        return { event: existing, deliveries, deduplicated: true };
      }
    }

    const ev = {
      id: genId('evt'),
      appId: resolvedAppId,
      eventType: cleanType,
      payload: payload && typeof payload === 'object' ? payload : { value: payload },
      idempotencyKey: idempotencyKey ? String(idempotencyKey).trim() : null,
      createdAt: new Date().toISOString(),
      matchedEndpointIds: []
    };
    this.state.events.push(ev);
    this.save();
    return { event: ev, deliveries: [], deduplicated: false };
  }

  createDelivery({ event, endpoint, status = 'PENDING', transformedPayload = null, replayedFromId = null, filterReason = null }) {
    const now = new Date().toISOString();
    const delivery = {
      id: genId('del'),
      msgId: `msg_${crypto.randomBytes(8).toString('hex')}`,
      eventId: event.id,
      appId: event.appId,
      endpointId: endpoint.id,
      endpointName: endpoint.name,
      endpointUrl: endpoint.url,
      eventType: event.eventType,
      status,
      attemptCount: 0,
      maxAttempts: endpoint.retryPolicy?.maxAttempts || DEFAULT_RETRY_POLICY.maxAttempts,
      nextAttemptAt: status === 'PENDING' ? now : null,
      lastStatusCode: null,
      lastLatencyMs: null,
      lastError: filterReason || null,
      replayedFromId,
      transformedPayload,
      attempts: [],
      createdAt: now,
      updatedAt: now
    };
    this.state.deliveries.push(delivery);
    this.save();
    return delivery;
  }

  listEvents({ appId = null, eventType = null, limit = 50 } = {}) {
    const n = Math.min(200, Math.max(1, Number(limit) || 50));
    return this.state.events
      .filter((e) => (!appId || e.appId === appId) && (!eventType || e.eventType.includes(eventType)))
      .slice(-n)
      .reverse();
  }

  getEvent(eventId) {
    const event = this.state.events.find((e) => e.id === eventId) || null;
    if (!event) return null;
    const deliveries = this.state.deliveries.filter((d) => d.eventId === event.id);
    return { ...event, deliveries };
  }

  listDeliveries({ appId = null, endpointId = null, status = null, eventType = null, limit = 100 } = {}) {
    const n = Math.min(500, Math.max(1, Number(limit) || 100));
    return this.state.deliveries
      .filter((d) =>
        (!appId || d.appId === appId) &&
        (!endpointId || d.endpointId === endpointId) &&
        (!status || d.status === status) &&
        (!eventType || d.eventType.includes(eventType))
      )
      .slice(-n)
      .reverse();
  }

  getDelivery(deliveryId) {
    return this.state.deliveries.find((d) => d.id === deliveryId) || null;
  }

  getDueDeliveries(nowMs = Date.now()) {
    return this.state.deliveries.filter((d) => {
      if (d.status !== 'PENDING' && d.status !== 'RETRYING') return false;
      if (!d.nextAttemptAt) return true;
      return Date.parse(d.nextAttemptAt) <= nowMs;
    });
  }

  /* ============================
   * Built-in Sandbox Sinks
   * ============================ */
  listSandboxSinks() {
    return this.state.sandboxSinks;
  }

  getSandboxSink(sinkId) {
    return this.state.sandboxSinks.find((s) => s.id === sinkId) || null;
  }

  createSandboxSink({ name = 'Local Test Sink', statusCode = 200, delayMs = 0, retryAfterSec = null, responseBody = { ok: true } }) {
    const sink = {
      id: genId('snk'),
      name: String(name || 'Test Sink').trim(),
      statusCode: Number(statusCode) || 200,
      delayMs: Math.min(10000, Math.max(0, Number(delayMs) || 0)),
      retryAfterSec: retryAfterSec !== null && retryAfterSec !== undefined ? Number(retryAfterSec) : null,
      responseBody,
      receivedCount: 0,
      requests: [],
      createdAt: new Date().toISOString()
    };
    this.state.sandboxSinks.push(sink);
    this.save();
    return sink;
  }

  updateSandboxSink(sinkId, patch) {
    const sink = this.getSandboxSink(sinkId);
    if (!sink) throw Object.assign(new Error('Sandbox sink not found'), { statusCode: 404, code: 'SINK_NOT_FOUND' });
    if (patch.name !== undefined) sink.name = String(patch.name).trim() || sink.name;
    if (patch.statusCode !== undefined) sink.statusCode = Number(patch.statusCode) || 200;
    if (patch.delayMs !== undefined) sink.delayMs = Math.min(10000, Math.max(0, Number(patch.delayMs) || 0));
    if (patch.retryAfterSec !== undefined) sink.retryAfterSec = patch.retryAfterSec === null ? null : Number(patch.retryAfterSec);
    if (patch.responseBody !== undefined) sink.responseBody = patch.responseBody;
    this.save();
    return sink;
  }

  recordSandboxReceipt(sinkId, receipt) {
    const sink = this.getSandboxSink(sinkId);
    if (!sink) return null;
    sink.receivedCount += 1;
    sink.requests.unshift({
      id: genId('req'),
      receivedAt: new Date().toISOString(),
      ...receipt
    });
    if (sink.requests.length > 50) {
      sink.requests.length = 50;
    }
    this.save();
    return sink;
  }

  /* ============================
   * Overview, Prometheus & Exports
   * ============================ */
  getOverview() {
    const deliveries = this.state.deliveries;
    const statusCounts = {
      PENDING: 0,
      RETRYING: 0,
      DELIVERED: 0,
      DLQ: 0,
      FILTERED: 0
    };
    const latencies = [];

    for (const d of deliveries) {
      statusCounts[d.status] = (statusCounts[d.status] || 0) + 1;
      if (typeof d.lastLatencyMs === 'number' && d.lastLatencyMs >= 0) {
        latencies.push(d.lastLatencyMs);
      }
    }

    latencies.sort((a, b) => a - b);
    const terminalAttempted = statusCounts.DELIVERED + statusCounts.DLQ;
    const successRate = terminalAttempted > 0
      ? Number(((statusCounts.DELIVERED / terminalAttempted) * 100).toFixed(2))
      : 100;
    const avgLatencyMs = latencies.length > 0
      ? Math.round(latencies.reduce((acc, v) => acc + v, 0) / latencies.length)
      : 0;
    const p95LatencyMs = computePercentile(latencies, 95);

    const openCircuits = this.state.endpoints.filter((e) => e.circuitBreaker?.state === 'OPEN').length;
    const halfOpenCircuits = this.state.endpoints.filter((e) => e.circuitBreaker?.state === 'HALF_OPEN').length;

    const endpointHealth = this.state.endpoints.map((ep) => {
      const epDel = deliveries.filter((d) => d.endpointId === ep.id);
      const ok = epDel.filter((d) => d.status === 'DELIVERED').length;
      const dlq = epDel.filter((d) => d.status === 'DLQ').length;
      const retrying = epDel.filter((d) => d.status === 'RETRYING' || d.status === 'PENDING').length;
      const denom = ok + dlq;
      const epLat = epDel.map((d) => d.lastLatencyMs).filter((x) => typeof x === 'number');
      const epAvgLat = epLat.length ? Math.round(epLat.reduce((a, b) => a + b, 0) / epLat.length) : 0;
      return {
        id: ep.id,
        name: ep.name,
        url: ep.url,
        appId: ep.appId,
        status: ep.status,
        circuitState: ep.circuitBreaker?.state || 'CLOSED',
        consecutiveFailures: ep.circuitBreaker?.consecutiveFailures || 0,
        delivered: ok,
        dlq,
        inFlight: retrying,
        successRate: denom > 0 ? Number(((ok / denom) * 100).toFixed(1)) : 100,
        avgLatencyMs: epAvgLat
      };
    });

    const auditVerification = this.verifyAuditChain();

    return {
      totals: {
        applications: this.state.applications.length,
        endpoints: this.state.endpoints.length,
        activeEndpoints: this.state.endpoints.filter((e) => e.status === 'ACTIVE').length,
        events: this.state.events.length,
        deliveries: deliveries.length
      },
      kpis: {
        successRatePct: successRate,
        dlqCount: statusCounts.DLQ,
        inFlightCount: statusCounts.PENDING + statusCounts.RETRYING,
        openCircuits,
        halfOpenCircuits,
        avgLatencyMs,
        p95LatencyMs
      },
      statusBreakdown: statusCounts,
      endpointHealth,
      auditIntegrity: auditVerification
    };
  }

  exportPrometheusMetrics() {
    const ov = this.getOverview();
    const lines = [
      '# HELP webhookvault_events_total Total webhook events ingested',
      '# TYPE webhookvault_events_total counter',
      `webhookvault_events_total ${ov.totals.events}`,
      '',
      '# HELP webhookvault_deliveries_total Total webhook deliveries partitioned by status',
      '# TYPE webhookvault_deliveries_total counter'
    ];

    for (const [status, count] of Object.entries(ov.statusBreakdown)) {
      lines.push(`webhookvault_deliveries_total{status="${status.toLowerCase()}"} ${count}`);
    }

    lines.push(
      '',
      '# HELP webhookvault_dlq_size Current number of deliveries in the Dead-Letter Queue',
      '# TYPE webhookvault_dlq_size gauge',
      `webhookvault_dlq_size ${ov.kpis.dlqCount}`,
      '',
      '# HELP webhookvault_delivery_success_rate_percent Delivery success percentage across terminal deliveries',
      '# TYPE webhookvault_delivery_success_rate_percent gauge',
      `webhookvault_delivery_success_rate_percent ${ov.kpis.successRatePct}`,
      '',
      '# HELP webhookvault_delivery_latency_ms_avg Average delivery latency in milliseconds',
      '# TYPE webhookvault_delivery_latency_ms_avg gauge',
      `webhookvault_delivery_latency_ms_avg ${ov.kpis.avgLatencyMs}`,
      '',
      '# HELP webhookvault_delivery_latency_ms_p95 P95 delivery latency in milliseconds',
      '# TYPE webhookvault_delivery_latency_ms_p95 gauge',
      `webhookvault_delivery_latency_ms_p95 ${ov.kpis.p95LatencyMs}`,
      '',
      '# HELP webhookvault_endpoint_circuit_open Whether an endpoint circuit breaker is OPEN (1) or not (0)',
      '# TYPE webhookvault_endpoint_circuit_open gauge'
    );

    for (const ep of this.state.endpoints) {
      const isOpen = ep.circuitBreaker?.state === 'OPEN' ? 1 : 0;
      const safeName = String(ep.name || ep.id).replace(/["\\]/g, '_');
      lines.push(`webhookvault_endpoint_circuit_open{endpoint_id="${ep.id}",endpoint_name="${safeName}"} ${isOpen}`);
    }

    lines.push('');
    return lines.join('\n');
  }

  exportDeliveriesCsv({ status = null, endpointId = null } = {}) {
    const rows = this.listDeliveries({ status, endpointId, limit: 500 });
    const header = [
      'delivery_id',
      'msg_id',
      'event_id',
      'event_type',
      'endpoint_id',
      'endpoint_name',
      'endpoint_url',
      'status',
      'attempt_count',
      'max_attempts',
      'last_status_code',
      'last_latency_ms',
      'last_error',
      'created_at',
      'updated_at'
    ];
    const lines = [header.join(',')];
    for (const d of rows) {
      lines.push([
        d.id,
        d.msgId,
        d.eventId,
        d.eventType,
        d.endpointId,
        d.endpointName,
        d.endpointUrl,
        d.status,
        d.attemptCount,
        d.maxAttempts,
        d.lastStatusCode ?? '',
        d.lastLatencyMs ?? '',
        d.lastError ?? '',
        d.createdAt,
        d.updatedAt
      ].map(csvSafeCell).join(','));
    }
    // Prepend UTF-8 BOM for clean Excel compatibility
    return `\uFEFF${lines.join('\r\n')}\r\n`;
  }

  exportIncidentBundle() {
    const overview = this.getOverview();
    const auditChain = this.verifyAuditChain();
    const dlqItems = this.listDeliveries({ status: 'DLQ', limit: 250 });
    const openCircuitEndpoints = this.state.endpoints
      .filter((e) => e.circuitBreaker?.state !== 'CLOSED')
      .map((e) => this.sanitizeEndpoint(e));

    return {
      bundleType: 'WEBHOOKVAULT_FORENSIC_INCIDENT_BUNDLE',
      generatedAt: new Date().toISOString(),
      auditIntegrity: auditChain,
      overview,
      openCircuitEndpoints,
      dlqCount: dlqItems.length,
      dlqDeliveries: dlqItems,
      recentAuditEntries: this.listAuditLog({ limit: 100 })
    };
  }
}
