'use strict';

const { randomId, actorLabel, signCertificate, appendAudit } = require('./security');
const { assertNotRecused } = require('./recusal-engine');

const CHECKIN_CADENCE_DAYS = [30, 60, 90, 180];

function ensureCheckinsForCase(state, caseObj) {
  const existing = state.retaliationCheckins.filter((c) => c.caseId === caseObj.id);
  if (existing.length > 0) return existing;
  const baseMs = new Date(caseObj.submittedAt).getTime();
  const created = [];
  for (const dayMark of CHECKIN_CADENCE_DAYS) {
    const rec = {
      id: randomId('chk', 5),
      caseId: caseObj.id,
      caseCode: caseObj.caseCode,
      dayMark,
      dueAt: new Date(baseMs + dayMark * 86400 * 1000).toISOString(),
      status: 'scheduled',
      welfareStatus: null,
      notes: null,
      completedAt: null,
      completedBy: null,
    };
    state.retaliationCheckins.push(rec);
    created.push(rec);
  }
  return created;
}

function recordCheckin(state, checkinId, input, actor) {
  const checkin = state.retaliationCheckins.find((c) => c.id === checkinId);
  if (!checkin) {
    const err = new Error(`Anti-retaliation check-in not found: ${checkinId}`);
    err.status = 404;
    err.code = 'CHECKIN_NOT_FOUND';
    throw err;
  }
  const caseObj = state.cases.find((c) => c.id === checkin.caseId);
  if (caseObj) assertNotRecused(caseObj, actor);

  const welfareStatus = String(input.welfareStatus || 'no_adverse_action').toLowerCase();
  const valid = ['no_adverse_action', 'monitoring_elevated', 'suspected_retaliation'];
  if (!valid.includes(welfareStatus)) {
    const err = new Error(`Invalid welfareStatus. Allowed: ${valid.join(', ')}`);
    err.status = 400;
    err.code = 'INVALID_WELFARE_STATUS';
    throw err;
  }

  checkin.status = 'completed';
  checkin.welfareStatus = welfareStatus;
  checkin.notes = String(input.notes || '').trim() || 'Welfare check completed via encrypted anonymous channel.';
  checkin.completedAt = new Date().toISOString();
  checkin.completedBy = actorLabel(actor);

  appendAudit(state, {
    actor,
    action: 'RETALIATION_CHECKIN_COMPLETED',
    resourceType: 'retaliation_checkin',
    resourceId: checkin.id,
    details: { caseCode: checkin.caseCode, dayMark: checkin.dayMark, welfareStatus },
  });

  return checkin;
}

function reportRetaliationIncident(state, input, actor, opts = {}) {
  const caseObj = state.cases.find((c) => c.id === input.caseId || c.caseCode === input.caseCode);
  if (!caseObj) {
    const err = new Error('Associated whistleblower case not found.');
    err.status = 404;
    err.code = 'CASE_NOT_FOUND';
    throw err;
  }
  if (!opts.fromAnonymousReporter) {
    assertNotRecused(caseObj, actor);
  }
  const actionType = String(input.actionType || 'adverse_employment_action').trim();
  const description = String(input.description || '').trim();
  if (description.length < 10) {
    const err = new Error('Retaliation report requires description (min 10 chars).');
    err.status = 400;
    err.code = 'RETALIATION_INVALID_INPUT';
    throw err;
  }

  const incident = {
    id: randomId('ret', 5),
    caseId: caseObj.id,
    caseCode: caseObj.caseCode,
    actionType,
    description,
    reportedVia: opts.fromAnonymousReporter ? 'anonymous_mailbox' : 'investigator_desk',
    status: 'open_escalated',
    hrFreezeEnforced: true,
    boardNotified: true,
    reportedAt: new Date().toISOString(),
    resolvedAt: null,
    resolvedBy: null,
    resolutionSummary: null,
    certificateId: null,
  };

  caseObj.hrFreezeActive = true;
  caseObj.boardAuditEscalated = true;
  state.retaliationIncidents.push(incident);

  appendAudit(state, {
    actor: opts.fromAnonymousReporter ? 'anonymous_reporter' : actor,
    action: 'RETALIATION_INCIDENT_REPORTED',
    resourceType: 'retaliation_incident',
    resourceId: incident.id,
    details: { caseCode: caseObj.caseCode, actionType, hrFreezeEnforced: true, boardNotified: true },
  });

  return incident;
}

function resolveRetaliationIncident(state, incidentId, input, actor) {
  const incident = state.retaliationIncidents.find((r) => r.id === incidentId);
  if (!incident) {
    const err = new Error(`Retaliation incident not found: ${incidentId}`);
    err.status = 404;
    err.code = 'RETALIATION_NOT_FOUND';
    throw err;
  }
  const caseObj = state.cases.find((c) => c.id === incident.caseId);
  if (caseObj) assertNotRecused(caseObj, actor);

  const resolutionSummary = String(input.resolutionSummary || '').trim();
  if (resolutionSummary.length < 15) {
    const err = new Error('Resolving a retaliation incident requires resolutionSummary (min 15 chars).');
    err.status = 400;
    err.code = 'RESOLUTION_SUMMARY_REQUIRED';
    throw err;
  }

  incident.status = 'mitigated';
  incident.resolvedAt = new Date().toISOString();
  incident.resolvedBy = actorLabel(actor);
  incident.resolutionSummary = resolutionSummary;

  const cert = signCertificate(state, 'WFRT1', {
    incidentId: incident.id,
    caseId: incident.caseId,
    caseCode: incident.caseCode,
    actionType: incident.actionType,
    status: incident.status,
    hrFreezeEnforced: incident.hrFreezeEnforced,
    resolvedBy: incident.resolvedBy,
    resolvedAt: incident.resolvedAt,
  });
  state.certificates.push(cert);
  incident.certificateId = cert.certId;
  if (caseObj) caseObj.certificateIds.push(cert.certId);

  appendAudit(state, {
    actor,
    action: 'RETALIATION_INCIDENT_MITIGATED',
    resourceType: 'retaliation_incident',
    resourceId: incident.id,
    details: { caseCode: incident.caseCode, certId: cert.certId },
  });

  return { incident, certificate: cert };
}

function listRetaliationOverview(state) {
  return {
    checkins: state.retaliationCheckins || [],
    incidents: state.retaliationIncidents || [],
    activeHrFreezes: (state.cases || []).filter((c) => c.hrFreezeActive).map((c) => ({
      caseId: c.id,
      caseCode: c.caseCode,
      status: c.status,
      boardAuditEscalated: c.boardAuditEscalated,
    })),
  };
}

module.exports = {
  CHECKIN_CADENCE_DAYS,
  ensureCheckinsForCase,
  recordCheckin,
  reportRetaliationIncident,
  resolveRetaliationIncident,
  listRetaliationOverview,
};
