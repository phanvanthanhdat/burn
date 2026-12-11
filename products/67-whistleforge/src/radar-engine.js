'use strict';

const { evaluateCaseSla } = require('./jurisdiction-engine');
const { appendAudit } = require('./security');

function runStatutoryRadarSweep(state, actor = 'system_radar', nowMs = Date.now()) {
  const alerts = [];

  for (const c of state.cases || []) {
    if (c.status === 'closed') continue;
    const sla = evaluateCaseSla(c, nowMs);
    if (sla.ackStatus === 'BREACHED') {
      alerts.push({
        type: 'sla.ack_breached',
        severity: 'critical',
        caseCode: c.caseCode,
        jurisdiction: c.jurisdiction,
        hoursRemaining: sla.ackHoursRemaining,
        message: `7-day statutory acknowledgement SLA BREACHED for ${c.caseCode}.`,
      });
    } else if (sla.ackStatus === 'WARNING') {
      alerts.push({
        type: 'sla.ack_warning',
        severity: 'high',
        caseCode: c.caseCode,
        jurisdiction: c.jurisdiction,
        hoursRemaining: sla.ackHoursRemaining,
        message: `7-day statutory acknowledgement due within ${sla.ackHoursRemaining}h for ${c.caseCode}.`,
      });
    }

    if (sla.feedbackStatus === 'BREACHED') {
      alerts.push({
        type: 'sla.feedback_breached',
        severity: 'critical',
        caseCode: c.caseCode,
        jurisdiction: c.jurisdiction,
        daysRemaining: sla.feedbackDaysRemaining,
        message: `Statutory feedback SLA BREACHED for ${c.caseCode}.`,
      });
    } else if (sla.feedbackStatus === 'WARNING') {
      alerts.push({
        type: 'sla.feedback_warning',
        severity: 'high',
        caseCode: c.caseCode,
        jurisdiction: c.jurisdiction,
        daysRemaining: sla.feedbackDaysRemaining,
        message: `Statutory feedback deadline within ${sla.feedbackDaysRemaining} days for ${c.caseCode}.`,
      });
    }
  }

  for (const chk of state.retaliationCheckins || []) {
    if (chk.status === 'scheduled' && new Date(chk.dueAt).getTime() <= nowMs) {
      alerts.push({
        type: 'retaliation.checkin_due',
        severity: 'medium',
        caseCode: chk.caseCode,
        checkinId: chk.id,
        dayMark: chk.dayMark,
        message: `Day-${chk.dayMark} anti-retaliation welfare check-in due for ${chk.caseCode}.`,
      });
    }
  }

  for (const inc of state.retaliationIncidents || []) {
    if (inc.status === 'open_escalated') {
      alerts.push({
        type: 'retaliation.incident_open',
        severity: 'critical',
        caseCode: inc.caseCode,
        incidentId: inc.id,
        message: `Unmitigated anti-retaliation alert (${inc.actionType}) requires Board/Legal action on ${inc.caseCode}.`,
      });
    }
  }

  const vaultArtifacts = (state.vault && state.vault.artifacts) || [];
  for (const a of vaultArtifacts) {
    if (!a.shredded && !a.legalHold && a.retentionUntil && new Date(a.retentionUntil).getTime() <= nowMs) {
      alerts.push({
        type: 'retention.purge_eligible',
        severity: 'low',
        artifactId: a.id,
        caseId: a.caseId,
        message: `Vault artifact ${a.id} reached statutory retention expiry and is eligible for GDPR Art. 17 crypto-shredding.`,
      });
    }
  }

  const summary = {
    sweptAt: new Date(nowMs).toISOString(),
    totalAlerts: alerts.length,
    criticalCount: alerts.filter((a) => a.severity === 'critical').length,
    highCount: alerts.filter((a) => a.severity === 'high').length,
    mediumCount: alerts.filter((a) => a.severity === 'medium').length,
    lowCount: alerts.filter((a) => a.severity === 'low').length,
    alerts,
  };

  state.lastRadarSweep = summary;
  appendAudit(state, {
    actor,
    action: 'STATUTORY_RADAR_SWEPT',
    resourceType: 'radar',
    resourceId: 'global',
    details: { totalAlerts: summary.totalAlerts, criticalCount: summary.criticalCount },
  });

  return summary;
}

module.exports = { runStatutoryRadarSweep };
