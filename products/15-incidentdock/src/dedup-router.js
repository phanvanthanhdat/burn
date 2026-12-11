import { generateId, sha256Hex, canonicalJson, appendAuditEvent } from './security.js';
import { startEscalationForIncident } from './escalation-engine.js';

const VALID_SEVERITIES = new Set(['P1', 'P2', 'P3', 'P4']);

export function normalizeSeverity(raw) {
  if (!raw) return 'P2';
  const s = String(raw).trim().toUpperCase();
  if (VALID_SEVERITIES.has(s)) return s;
  if (['CRITICAL', 'CRIT', 'SEV1', 'EMERGENCY', 'HIGHEST', 'PAGE'].includes(s)) return 'P1';
  if (['HIGH', 'ERROR', 'SEV2', 'MAJOR'].includes(s)) return 'P2';
  if (['WARNING', 'WARN', 'MEDIUM', 'SEV3', 'MODERATE'].includes(s)) return 'P3';
  if (['LOW', 'INFO', 'INFORMATIONAL', 'SEV4', 'MINOR'].includes(s)) return 'P4';
  return 'P2';
}

export function computeAlertFingerprint({ serviceId, source = 'api', title = '', labels = {} }) {
  const cleanLabels = {};
  for (const [k, v] of Object.entries(labels || {})) {
    if (['instance_ephemeral_id', 'pod_uid', 'timestamp'].includes(k)) continue;
    cleanLabels[k] = String(v);
  }
  const normalizedTitle = String(title || '')
    .trim()
    .toLowerCase()
    .replace(/\b\d{4}-\d{2}-\d{2}t\d{2}:\d{2}:\d{2}[^\s]*/gi, '<ts>')
    .replace(/\s+/g, ' ');

  const hash = sha256Hex(canonicalJson({
    serviceId: serviceId || 'default',
    source: String(source || 'api').toLowerCase(),
    title: normalizedTitle,
    labels: cleanLabels
  }));
  return `fp_${hash.slice(0, 20)}`;
}

export function isServiceInMaintenance(state, serviceId, nowMs = Date.now()) {
  for (const mw of state.maintenanceWindows || []) {
    if (mw.cancelled) continue;
    const start = new Date(mw.startAt).getTime();
    const end = new Date(mw.endAt).getTime();
    if (!Number.isFinite(start) || !Number.isFinite(end)) continue;
    if (nowMs < start || nowMs >= end) continue;
    const targets = Array.isArray(mw.serviceIds) ? mw.serviceIds : ['*'];
    if (targets.includes('*') || (serviceId && targets.includes(serviceId))) {
      return mw;
    }
  }
  return null;
}

function getFieldValue(event, field) {
  if (!field) return undefined;
  if (field === 'serviceId') return event.serviceId;
  if (field === 'severity') return event.severity;
  if (field === 'source') return event.source;
  if (field === 'title') return event.title;
  if (field === 'dedupKey') return event.dedupKey;
  if (field.startsWith('labels.')) {
    const key = field.slice(7);
    return event.labels ? event.labels[key] : undefined;
  }
  return undefined;
}

function matchCondition(event, cond) {
  const actual = getFieldValue(event, cond.field);
  const op = cond.op || 'eq';
  const expected = cond.value;

  if (op === 'exists') return actual !== undefined && actual !== null && actual !== '';
  if (actual === undefined || actual === null) return false;
  const actualStr = String(actual);
  const expectedStr = String(expected ?? '');

  if (op === 'eq') return actualStr.toLowerCase() === expectedStr.toLowerCase();
  if (op === 'neq') return actualStr.toLowerCase() !== expectedStr.toLowerCase();
  if (op === 'contains') return actualStr.toLowerCase().includes(expectedStr.toLowerCase());
  if (op === 'prefix') return actualStr.toLowerCase().startsWith(expectedStr.toLowerCase());
  if (op === 'in') {
    const list = Array.isArray(expected) ? expected : String(expected || '').split(',').map((s) => s.trim());
    return list.some((item) => String(item).toLowerCase() === actualStr.toLowerCase());
  }
  return false;
}

export function evaluateRoutingRules(state, normalizedEvent) {
  const rules = (state.routingRules || [])
    .filter((r) => r.enabled !== false)
    .slice()
    .sort((a, b) => (Number(a.priority) || 100) - (Number(b.priority) || 100));

  const matchedRules = [];
  const result = {
    severity: normalizedEvent.severity,
    escalationPolicyId: normalizedEvent.escalationPolicyId || null,
    suppress: false,
    suppressReason: null,
    tags: Array.isArray(normalizedEvent.tags) ? [...normalizedEvent.tags] : []
  };

  for (const rule of rules) {
    const conditions = Array.isArray(rule.conditions) ? rule.conditions : [];
    const logic = rule.matchMode === 'any' ? 'any' : 'all';
    const matched =
      conditions.length === 0
        ? true
        : logic === 'any'
          ? conditions.some((c) => matchCondition({ ...normalizedEvent, severity: result.severity }, c))
          : conditions.every((c) => matchCondition({ ...normalizedEvent, severity: result.severity }, c));

    if (!matched) continue;
    matchedRules.push({ id: rule.id, name: rule.name });
    const actions = rule.actions || {};
    if (actions.setSeverity) {
      result.severity = normalizeSeverity(actions.setSeverity);
    }
    if (actions.routeEscalationPolicyId) {
      result.escalationPolicyId = actions.routeEscalationPolicyId;
    }
    if (Array.isArray(actions.addTags)) {
      for (const tag of actions.addTags) {
        if (tag && !result.tags.includes(tag)) result.tags.push(tag);
      }
    }
    if (actions.suppress === true) {
      result.suppress = true;
      result.suppressReason = actions.suppressReason || `Suppressed by routing rule "${rule.name}"`;
    }
    if (rule.stopOnMatch !== false) {
      break;
    }
  }

  return { ...result, matchedRules };
}

export function normalizeAlertmanagerPayload(payload, fallbackServiceId = null) {
  const alerts = Array.isArray(payload?.alerts) ? payload.alerts : [];
  const commonLabels = payload?.commonLabels || {};
  const commonAnnotations = payload?.commonAnnotations || {};

  return alerts.map((a) => {
    const labels = { ...commonLabels, ...(a.labels || {}) };
    const annotations = { ...commonAnnotations, ...(a.annotations || {}) };
    const action = String(a.status || payload?.status || 'firing').toLowerCase() === 'resolved' ? 'resolve' : 'trigger';
    const title =
      annotations.summary ||
      labels.alertname ||
      annotations.description ||
      'Prometheus Alertmanager Alert';
    const serviceId = labels.serviceId || labels.service || fallbackServiceId || null;
    const dedupKey = a.fingerprint
      ? `am_${a.fingerprint}`
      : computeAlertFingerprint({ serviceId: serviceId || 'default', source: 'alertmanager', title, labels });

    return {
      action,
      source: 'alertmanager',
      serviceId,
      title,
      description: annotations.description || annotations.message || '',
      severity: normalizeSeverity(labels.severity || labels.priority || 'P2'),
      dedupKey,
      labels,
      details: {
        generatorURL: a.generatorURL || null,
        startsAt: a.startsAt || null,
        endsAt: a.endsAt || null,
        receiver: payload?.receiver || null,
        groupKey: payload?.groupKey || null
      }
    };
  });
}

export function ingestNormalizedEvent(state, rawEvent, options = {}) {
  const nowMs = Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const actor = options.actor || rawEvent.source || 'ingest';
  const emitEvent = typeof options.emitEvent === 'function' ? options.emitEvent : () => {};
  const dispatchNotifications = typeof options.dispatchNotifications === 'function' ? options.dispatchNotifications : null;

  // Resolve service by ID or slug/name
  let service = null;
  if (rawEvent.serviceId) {
    service = state.services.find(
      (s) => s.id === rawEvent.serviceId || s.slug === rawEvent.serviceId || s.name.toLowerCase() === String(rawEvent.serviceId).toLowerCase()
    );
  }
  if (!service && state.services.length > 0) {
    service = state.services[0];
  }

  const serviceId = service ? service.id : rawEvent.serviceId || 'svc_unassigned';
  const action = ['trigger', 'acknowledge', 'resolve'].includes(String(rawEvent.action || 'trigger').toLowerCase())
    ? String(rawEvent.action || 'trigger').toLowerCase()
    : 'trigger';

  const normalized = {
    action,
    source: String(rawEvent.source || 'api'),
    serviceId,
    title: String(rawEvent.title || 'Untitled Alert').trim(),
    description: String(rawEvent.description || '').trim(),
    severity: normalizeSeverity(rawEvent.severity || 'P2'),
    labels: rawEvent.labels && typeof rawEvent.labels === 'object' ? rawEvent.labels : {},
    details: rawEvent.details && typeof rawEvent.details === 'object' ? rawEvent.details : {},
    tags: Array.isArray(rawEvent.tags) ? rawEvent.tags : [],
    escalationPolicyId: rawEvent.escalationPolicyId || (service ? service.escalationPolicyId : null)
  };
  normalized.dedupKey = rawEvent.dedupKey
    ? String(rawEvent.dedupKey).trim()
    : computeAlertFingerprint(normalized);

  state.counters.alertsIngested = (state.counters.alertsIngested || 0) + 1;

  // Record raw alert log
  const alertRecord = {
    id: generateId('alt'),
    receivedAt: nowIso,
    action: normalized.action,
    source: normalized.source,
    serviceId: normalized.serviceId,
    title: normalized.title,
    severity: normalized.severity,
    dedupKey: normalized.dedupKey,
    labels: normalized.labels,
    disposition: 'processed',
    incidentId: null
  };

  // Find existing open incident with matching dedupKey
  const openIncident = state.incidents.find(
    (inc) => inc.dedupKey === normalized.dedupKey && inc.status !== 'resolved'
  );

  // Handle RESOLVE action
  if (normalized.action === 'resolve') {
    if (!openIncident) {
      alertRecord.disposition = 'noop_no_open_incident';
      state.alerts.push(alertRecord);
      return { outcome: 'noop', alert: alertRecord, incident: null };
    }
    openIncident.status = 'resolved';
    openIncident.resolvedAt = nowIso;
    openIncident.resolvedBy = actor;
    openIncident.autoResolved = true;
    openIncident.nextEscalationAt = null;
    openIncident.snoozeUntil = null;
    openIncident.resolutionNote = rawEvent.note || `Auto-resolved by ${normalized.source} event`;
    openIncident.mttrSeconds = Math.max(0, Math.round((nowMs - new Date(openIncident.triggeredAt).getTime()) / 1000));
    openIncident.timeline.push({
      id: generateId('tl'),
      timestamp: nowIso,
      type: 'auto_resolved',
      actor,
      message: `Auto-resolved via ${normalized.source} (${normalized.dedupKey})`
    });
    alertRecord.disposition = 'resolved_incident';
    alertRecord.incidentId = openIncident.id;
    state.alerts.push(alertRecord);

    appendAuditEvent(state, {
      action: 'incident.auto_resolved',
      actor,
      resourceType: 'incident',
      resourceId: openIncident.id,
      details: { dedupKey: normalized.dedupKey, mttrSeconds: openIncident.mttrSeconds },
      timestamp: nowIso
    });
    emitEvent('incident.resolved', { incident: openIncident });
    if (dispatchNotifications) {
      dispatchNotifications('incident.resolved', openIncident, { reason: 'auto_resolved' });
    }
    return { outcome: 'resolved', alert: alertRecord, incident: openIncident };
  }

  // Handle ACKNOWLEDGE action via event API
  if (normalized.action === 'acknowledge') {
    if (!openIncident) {
      alertRecord.disposition = 'noop_no_open_incident';
      state.alerts.push(alertRecord);
      return { outcome: 'noop', alert: alertRecord, incident: null };
    }
    if (openIncident.status === 'triggered') {
      openIncident.status = 'acknowledged';
      openIncident.acknowledgedAt = nowIso;
      openIncident.acknowledgedBy = actor;
      openIncident.nextEscalationAt = null;
      openIncident.mttaSeconds = Math.max(0, Math.round((nowMs - new Date(openIncident.triggeredAt).getTime()) / 1000));
      openIncident.timeline.push({
        id: generateId('tl'),
        timestamp: nowIso,
        type: 'acknowledged',
        actor,
        message: `Acknowledged via ${normalized.source} event`
      });
    }
    alertRecord.disposition = 'acknowledged_incident';
    alertRecord.incidentId = openIncident.id;
    state.alerts.push(alertRecord);
    emitEvent('incident.acknowledged', { incident: openIncident });
    return { outcome: 'acknowledged', alert: alertRecord, incident: openIncident };
  }

  // TRIGGER action: check maintenance window & routing rules first
  const maintenance = isServiceInMaintenance(state, normalized.serviceId, nowMs);
  if (maintenance) {
    state.counters.alertsSuppressed = (state.counters.alertsSuppressed || 0) + 1;
    alertRecord.disposition = 'suppressed_maintenance';
    alertRecord.suppressionReason = `Maintenance window: ${maintenance.title}`;
    state.alerts.push(alertRecord);
    appendAuditEvent(state, {
      action: 'alert.suppressed_maintenance',
      actor,
      resourceType: 'maintenance_window',
      resourceId: maintenance.id,
      details: { serviceId: normalized.serviceId, dedupKey: normalized.dedupKey, title: normalized.title },
      timestamp: nowIso
    });
    return { outcome: 'suppressed_maintenance', alert: alertRecord, incident: null, maintenanceWindow: maintenance };
  }

  const routed = evaluateRoutingRules(state, normalized);
  if (routed.suppress) {
    state.counters.alertsSuppressed = (state.counters.alertsSuppressed || 0) + 1;
    alertRecord.disposition = 'suppressed_rule';
    alertRecord.suppressionReason = routed.suppressReason;
    alertRecord.matchedRules = routed.matchedRules;
    state.alerts.push(alertRecord);
    return { outcome: 'suppressed_rule', alert: alertRecord, incident: null, matchedRules: routed.matchedRules };
  }

  // Deduplicate into existing open incident
  if (openIncident) {
    state.counters.alertsDeduplicated = (state.counters.alertsDeduplicated || 0) + 1;
    openIncident.alertCount = (openIncident.alertCount || 1) + 1;
    openIncident.lastAlertAt = nowIso;
    // Upgrade severity if incoming alert is more severe (e.g. P3 -> P1)
    const rank = { P1: 1, P2: 2, P3: 3, P4: 4 };
    if (rank[routed.severity] < rank[openIncident.severity]) {
      const oldSev = openIncident.severity;
      openIncident.severity = routed.severity;
      openIncident.timeline.push({
        id: generateId('tl'),
        timestamp: nowIso,
        type: 'severity_upgraded',
        actor,
        message: `Severity escalated from ${oldSev} to ${routed.severity} on duplicate alert #${openIncident.alertCount}`
      });
    } else {
      openIncident.timeline.push({
        id: generateId('tl'),
        timestamp: nowIso,
        type: 'alert_deduplicated',
        actor,
        message: `Deduplicated alert #${openIncident.alertCount} (${normalized.source}): ${normalized.title}`
      });
    }
    alertRecord.disposition = 'deduplicated';
    alertRecord.incidentId = openIncident.id;
    alertRecord.matchedRules = routed.matchedRules;
    state.alerts.push(alertRecord);
    emitEvent('incident.deduped', { incident: openIncident, alertCount: openIncident.alertCount });
    return { outcome: 'deduplicated', alert: alertRecord, incident: openIncident, matchedRules: routed.matchedRules };
  }

  // Create new incident
  state.counters.incidentSeq = (state.counters.incidentSeq || 0) + 1;
  const incidentNumber = state.counters.incidentSeq;
  const slaCfg = (state.slaTargets && state.slaTargets[routed.severity]) || { ackMinutes: 15, resolveMinutes: 240 };

  const incident = {
    id: generateId('inc'),
    incidentKey: `INC-${String(incidentNumber).padStart(4, '0')}`,
    number: incidentNumber,
    title: normalized.title,
    description: normalized.description,
    serviceId: normalized.serviceId,
    teamId: service ? service.teamId : null,
    severity: routed.severity,
    status: 'triggered',
    source: normalized.source,
    dedupKey: normalized.dedupKey,
    labels: normalized.labels,
    details: normalized.details,
    tags: routed.tags,
    matchedRules: routed.matchedRules,
    escalationPolicyId: routed.escalationPolicyId || (state.escalationPolicies[0]?.id ?? null),
    currentStepIndex: -1,
    repeatCycle: 0,
    nextEscalationAt: null,
    assignedResponderIds: [],
    alertCount: 1,
    triggeredAt: nowIso,
    lastAlertAt: nowIso,
    acknowledgedAt: null,
    acknowledgedBy: null,
    resolvedAt: null,
    resolvedBy: null,
    autoResolved: false,
    snoozeUntil: null,
    mttaSeconds: null,
    mttrSeconds: null,
    ackSlaDueAt: new Date(nowMs + slaCfg.ackMinutes * 60_000).toISOString(),
    resolveSlaDueAt: new Date(nowMs + slaCfg.resolveMinutes * 60_000).toISOString(),
    postmortemId: null,
    notes: [],
    notifications: [],
    timeline: [
      {
        id: generateId('tl'),
        timestamp: nowIso,
        type: 'triggered',
        actor,
        message: `Incident ${`INC-${String(incidentNumber).padStart(4, '0')}`} triggered [${routed.severity}] via ${normalized.source}: ${normalized.title}`
      }
    ]
  };

  state.incidents.push(incident);
  alertRecord.disposition = 'created_incident';
  alertRecord.incidentId = incident.id;
  alertRecord.matchedRules = routed.matchedRules;
  state.alerts.push(alertRecord);

  // Immediately kick off Step 0 escalation
  startEscalationForIncident(state, incident, nowMs, { emitEvent, dispatchNotifications });

  appendAuditEvent(state, {
    action: 'incident.triggered',
    actor,
    resourceType: 'incident',
    resourceId: incident.id,
    details: {
      incidentKey: incident.incidentKey,
      serviceId: incident.serviceId,
      severity: incident.severity,
      dedupKey: incident.dedupKey,
      assignedResponderIds: incident.assignedResponderIds
    },
    timestamp: nowIso
  });
  emitEvent('incident.triggered', { incident });

  return { outcome: 'created', alert: alertRecord, incident, matchedRules: routed.matchedRules };
}
