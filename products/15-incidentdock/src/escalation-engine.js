import { generateId, appendAuditEvent } from './security.js';
import { resolveScheduleOnCall } from './schedule-engine.js';

function buildRespondersMap(state) {
  return new Map((state.responders || []).map((r) => [r.id, r]));
}

export function resolveStepTargets(state, step, nowMs = Date.now()) {
  const respondersMap = buildRespondersMap(state);
  const resolved = [];
  const seen = new Set();

  for (const target of step?.targets || []) {
    if (target.type === 'responder') {
      const r = respondersMap.get(target.id);
      if (r && !seen.has(r.id)) {
        seen.add(r.id);
        resolved.push({
          responderId: r.id,
          name: r.name,
          email: r.email,
          channel: r.channels?.[0] || 'webhook',
          via: 'direct_responder'
        });
      }
    } else if (target.type === 'schedule') {
      const sched = (state.schedules || []).find((s) => s.id === target.id);
      if (sched) {
        const onCall = resolveScheduleOnCall(sched, state.overrides, nowMs, respondersMap);
        if (onCall && onCall.responderId && !seen.has(onCall.responderId)) {
          seen.add(onCall.responderId);
          const r = respondersMap.get(onCall.responderId);
          resolved.push({
            responderId: onCall.responderId,
            name: onCall.responderName,
            email: onCall.responderEmail,
            channel: r?.channels?.[0] || 'webhook',
            via: `schedule:${sched.name} (${onCall.sourceType})`
          });
        }
      }
    }
  }
  return resolved;
}

function executeEscalationStep(state, incident, policy, stepIndex, repeatCycle, nowMs, hooks = {}) {
  const nowIso = new Date(nowMs).toISOString();
  const step = policy.steps[stepIndex];
  if (!step) return false;

  const targets = resolveStepTargets(state, step, nowMs);
  incident.currentStepIndex = stepIndex;
  incident.repeatCycle = repeatCycle;

  for (const t of targets) {
    if (!incident.assignedResponderIds.includes(t.responderId)) {
      incident.assignedResponderIds.push(t.responderId);
    }
    state.counters.notificationsDispatched = (state.counters.notificationsDispatched || 0) + 1;
    incident.notifications.push({
      id: generateId('ntf'),
      sentAt: nowIso,
      stepIndex,
      repeatCycle,
      responderId: t.responderId,
      responderName: t.name,
      channel: t.channel,
      via: t.via,
      status: 'dispatched'
    });
  }

  state.counters.escalationsTriggered = (state.counters.escalationsTriggered || 0) + 1;
  const targetNames = targets.length ? targets.map((t) => `${t.name} (${t.via})`).join(', ') : 'No on-call responder resolved';
  incident.timeline.push({
    id: generateId('tl'),
    timestamp: nowIso,
    type: stepIndex === 0 && repeatCycle === 0 ? 'paged_tier_1' : 'escalated',
    actor: 'escalation-engine',
    message: `Policy "${policy.name}" Step ${stepIndex + 1}${repeatCycle > 0 ? ` (Repeat #${repeatCycle})` : ''}: paged ${targetNames}`
  });

  // Compute next escalation timer
  const delayMin = Math.max(1, Number(step.delayMinutes) || 10);
  const hasNextStep = stepIndex + 1 < policy.steps.length;
  const maxRepeats = Math.max(0, Number(policy.repeatCount) || 0);
  const canRepeat = !hasNextStep && repeatCycle < maxRepeats;

  if (hasNextStep || canRepeat) {
    incident.nextEscalationAt = new Date(nowMs + delayMin * 60_000).toISOString();
  } else {
    incident.nextEscalationAt = null;
  }

  if (typeof hooks.emitEvent === 'function') {
    hooks.emitEvent('incident.escalated', { incident, stepIndex, repeatCycle, targets });
  }
  if (typeof hooks.dispatchNotifications === 'function') {
    const eventType = stepIndex === 0 && repeatCycle === 0 ? 'incident.triggered' : 'incident.escalated';
    hooks.dispatchNotifications(eventType, incident, { stepIndex, repeatCycle, targets, policyName: policy.name });
  }
  return true;
}

export function startEscalationForIncident(state, incident, nowMs = Date.now(), hooks = {}) {
  const policy = (state.escalationPolicies || []).find((p) => p.id === incident.escalationPolicyId);
  if (!policy || !Array.isArray(policy.steps) || policy.steps.length === 0) {
    return false;
  }
  return executeEscalationStep(state, incident, policy, 0, 0, nowMs, hooks);
}

export function manuallyEscalateIncident(state, incident, actor = 'admin', nowMs = Date.now(), hooks = {}) {
  if (!incident || incident.status === 'resolved') {
    return { escalated: false, reason: 'INCIDENT_RESOLVED' };
  }
  const policy = (state.escalationPolicies || []).find((p) => p.id === incident.escalationPolicyId);
  if (!policy || !policy.steps?.length) {
    return { escalated: false, reason: 'NO_ESCALATION_POLICY' };
  }

  let nextStep = incident.currentStepIndex + 1;
  let nextCycle = incident.repeatCycle || 0;
  if (nextStep >= policy.steps.length) {
    nextStep = 0;
    nextCycle += 1;
  }

  // Manual escalation re-triggers if it was acknowledged
  if (incident.status === 'acknowledged') {
    incident.status = 'triggered';
    incident.snoozeUntil = null;
  }

  executeEscalationStep(state, incident, policy, nextStep, nextCycle, nowMs, hooks);
  appendAuditEvent(state, {
    action: 'incident.manual_escalate',
    actor,
    resourceType: 'incident',
    resourceId: incident.id,
    details: { stepIndex: nextStep, repeatCycle: nextCycle },
    timestamp: new Date(nowMs).toISOString()
  });
  return { escalated: true, stepIndex: nextStep, repeatCycle: nextCycle };
}

export function evaluateEscalationTick(state, nowMs = Date.now(), hooks = {}) {
  const nowIso = new Date(nowMs).toISOString();
  const actions = [];

  for (const incident of state.incidents || []) {
    if (incident.status === 'resolved') continue;

    // 1. Check expired snooze on acknowledged incidents -> reopen to triggered
    if (incident.status === 'acknowledged' && incident.snoozeUntil) {
      const snoozeMs = new Date(incident.snoozeUntil).getTime();
      if (Number.isFinite(snoozeMs) && nowMs >= snoozeMs) {
        incident.status = 'triggered';
        incident.snoozeUntil = null;
        incident.timeline.push({
          id: generateId('tl'),
          timestamp: nowIso,
          type: 'snooze_expired',
          actor: 'escalation-engine',
          message: 'Snooze timer expired; incident re-opened to triggered and escalation resumed'
        });
        const policy = (state.escalationPolicies || []).find((p) => p.id === incident.escalationPolicyId);
        if (policy && policy.steps?.length) {
          const stepIdx = Math.max(0, Math.min(incident.currentStepIndex, policy.steps.length - 1));
          executeEscalationStep(state, incident, policy, stepIdx, incident.repeatCycle || 0, nowMs, hooks);
        }
        appendAuditEvent(state, {
          action: 'incident.snooze_expired',
          actor: 'escalation-engine',
          resourceType: 'incident',
          resourceId: incident.id,
          details: { incidentKey: incident.incidentKey },
          timestamp: nowIso
        });
        actions.push({ type: 'snooze_reopened', incidentId: incident.id });
        continue;
      }
    }

    // 2. Check due escalation steps on unacknowledged triggered incidents
    if (incident.status === 'triggered' && incident.nextEscalationAt) {
      const dueMs = new Date(incident.nextEscalationAt).getTime();
      if (Number.isFinite(dueMs) && nowMs >= dueMs) {
        const policy = (state.escalationPolicies || []).find((p) => p.id === incident.escalationPolicyId);
        if (!policy || !policy.steps?.length) {
          incident.nextEscalationAt = null;
          continue;
        }
        const maxRepeats = Math.max(0, Number(policy.repeatCount) || 0);
        let nextStep = incident.currentStepIndex + 1;
        let nextCycle = incident.repeatCycle || 0;
        if (nextStep >= policy.steps.length) {
          if (nextCycle < maxRepeats) {
            nextStep = 0;
            nextCycle += 1;
          } else {
            incident.nextEscalationAt = null;
            continue;
          }
        }
        executeEscalationStep(state, incident, policy, nextStep, nextCycle, nowMs, hooks);
        appendAuditEvent(state, {
          action: 'incident.auto_escalated',
          actor: 'escalation-engine',
          resourceType: 'incident',
          resourceId: incident.id,
          details: { stepIndex: nextStep, repeatCycle: nextCycle },
          timestamp: nowIso
        });
        actions.push({ type: 'escalated', incidentId: incident.id, stepIndex: nextStep, repeatCycle: nextCycle });
      }
    }
  }

  return actions;
}

export function computeSlaAndReliabilityMetrics(state, nowMs = Date.now()) {
  const incidents = state.incidents || [];
  const openIncidents = incidents.filter((i) => i.status !== 'resolved');
  const triggeredIncidents = incidents.filter((i) => i.status === 'triggered');
  const ackedIncidents = incidents.filter((i) => i.status === 'acknowledged');
  const resolvedIncidents = incidents.filter((i) => i.status === 'resolved');

  const mttaValues = incidents.filter((i) => Number.isFinite(i.mttaSeconds)).map((i) => i.mttaSeconds);
  const mttrValues = resolvedIncidents.filter((i) => Number.isFinite(i.mttrSeconds)).map((i) => i.mttrSeconds);

  const avg = (arr) => (arr.length ? Math.round(arr.reduce((a, b) => a + b, 0) / arr.length) : 0);

  let ackSlaBreaches = 0;
  let resolveSlaBreaches = 0;
  const bySeverity = {
    P1: { total: 0, open: 0, ackBreaches: 0, resolveBreaches: 0 },
    P2: { total: 0, open: 0, ackBreaches: 0, resolveBreaches: 0 },
    P3: { total: 0, open: 0, ackBreaches: 0, resolveBreaches: 0 },
    P4: { total: 0, open: 0, ackBreaches: 0, resolveBreaches: 0 }
  };

  for (const inc of incidents) {
    const sev = bySeverity[inc.severity] ? inc.severity : 'P2';
    bySeverity[sev].total += 1;
    if (inc.status !== 'resolved') bySeverity[sev].open += 1;

    const ackDue = new Date(inc.ackSlaDueAt).getTime();
    const ackRef = inc.acknowledgedAt ? new Date(inc.acknowledgedAt).getTime() : inc.resolvedAt ? new Date(inc.resolvedAt).getTime() : nowMs;
    if (Number.isFinite(ackDue) && ackRef > ackDue) {
      ackSlaBreaches += 1;
      bySeverity[sev].ackBreaches += 1;
    }

    const resDue = new Date(inc.resolveSlaDueAt).getTime();
    const resRef = inc.resolvedAt ? new Date(inc.resolvedAt).getTime() : nowMs;
    if (Number.isFinite(resDue) && resRef > resDue) {
      resolveSlaBreaches += 1;
      bySeverity[sev].resolveBreaches += 1;
    }
  }

  const totalIncidents = incidents.length;
  const ackSlaCompliancePct = totalIncidents ? Number((((totalIncidents - ackSlaBreaches) / totalIncidents) * 100).toFixed(1)) : 100;
  const resolveSlaCompliancePct = totalIncidents ? Number((((totalIncidents - resolveSlaBreaches) / totalIncidents) * 100).toFixed(1)) : 100;

  const alertsIngested = state.counters?.alertsIngested || 0;
  const alertsDeduped = state.counters?.alertsDeduplicated || 0;
  const alertsSuppressed = state.counters?.alertsSuppressed || 0;
  const noiseReductionPct = alertsIngested > 0
    ? Number((((alertsDeduped + alertsSuppressed) / alertsIngested) * 100).toFixed(1))
    : 0;

  // Responder burnout / fairness load breakdown
  const responderLoad = (state.responders || []).map((r) => {
    let pagesReceived = 0;
    let incidentsHandled = 0;
    let offHoursPages = 0;
    for (const inc of incidents) {
      if ((inc.assignedResponderIds || []).includes(r.id) || inc.acknowledgedBy === r.id || inc.resolvedBy === r.id) {
        incidentsHandled += 1;
      }
      for (const n of inc.notifications || []) {
        if (n.responderId === r.id) {
          pagesReceived += 1;
          const h = new Date(n.sentAt).getUTCHours();
          if (h < 8 || h >= 20) offHoursPages += 1;
        }
      }
    }
    const burnoutRisk = pagesReceived >= 8 || offHoursPages >= 4 ? 'high' : pagesReceived >= 4 ? 'moderate' : 'healthy';
    return {
      responderId: r.id,
      name: r.name,
      email: r.email,
      teamId: r.teamId,
      pagesReceived,
      incidentsHandled,
      offHoursPages,
      burnoutRisk
    };
  });

  const postmortems = state.postmortems || [];
  const totalActionItems = postmortems.reduce((acc, pm) => acc + (pm.actionItems?.length || 0), 0);
  const doneActionItems = postmortems.reduce(
    (acc, pm) => acc + (pm.actionItems || []).filter((a) => a.status === 'done').length,
    0
  );

  return {
    totalIncidents,
    openCount: openIncidents.length,
    triggeredCount: triggeredIncidents.length,
    acknowledgedCount: ackedIncidents.length,
    resolvedCount: resolvedIncidents.length,
    mttaSecondsAvg: avg(mttaValues),
    mttrSecondsAvg: avg(mttrValues),
    ackSlaBreaches,
    resolveSlaBreaches,
    ackSlaCompliancePct,
    resolveSlaCompliancePct,
    alertsIngested,
    alertsDeduplicated: alertsDeduped,
    alertsSuppressed,
    noiseReductionPct,
    escalationsTriggered: state.counters?.escalationsTriggered || 0,
    notificationsDispatched: state.counters?.notificationsDispatched || 0,
    bySeverity,
    responderLoad,
    postmortemsTotal: postmortems.length,
    postmortemsPublished: postmortems.filter((p) => p.status === 'published').length,
    actionItemsTotal: totalActionItems,
    actionItemsCompleted: doneActionItems
  };
}
