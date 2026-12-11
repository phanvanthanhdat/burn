'use strict';

const { genId, nowIso, appendAudit } = require('./security');

function hasRecentAlert(state, dedupKey, cooldownMs = 24 * 3600 * 1000) {
  const cutoff = Date.now() - cooldownMs;
  return state.radarAlerts.some(
    (a) => a.dedupKey === dedupKey && Date.parse(a.createdAt) >= cutoff
  );
}

function runRadarSweep(state, actor) {
  const nowMs = Date.now();
  const newAlerts = [];

  const emit = (dedupKey, severity, category, resourceId, message) => {
    if (hasRecentAlert(state, dedupKey)) return;
    const alert = {
      id: genId('rad'),
      dedupKey,
      severity,
      category,
      resourceId,
      message,
      acknowledged: false,
      createdAt: nowIso()
    };
    state.radarAlerts.push(alert);
    newAlerts.push(alert);
  };

  for (const rep of state.reports) {
    const isActive = ['new', 'triaging', 'triaged', 'remediating', 'needs_more_info'].includes(rep.status);
    if (!isActive) continue;

    // 1. ISO 29147 First-Response SLA Breach
    if (!rep.firstRespondedAt && rep.firstResponseDueAt && Date.parse(rep.firstResponseDueAt) < nowMs) {
      emit(
        `frt:${rep.id}`,
        'high',
        'FIRST_RESPONSE_SLA_BREACH',
        rep.id,
        `Report ${rep.id} ("${rep.title}") missed ${state.workspace.firstResponseSlaHours}h first-response SLA`
      );
    }

    // 2. EU CRA 24h Early Warning for Actively Exploited Vulnerabilities
    if (rep.activelyExploited && rep.status !== 'resolved' && rep.status !== 'disclosed') {
      emit(
        `cra:${rep.id}`,
        'critical',
        'EU_CRA_24H_EARLY_WARNING',
        rep.id,
        `Actively exploited vulnerability ${rep.id} requires EU CRA 24-hour CSIRT early warning assessment`
      );
    }

    // 3. Remediation SLA Breach
    if (rep.remediationDueAt && Date.parse(rep.remediationDueAt) < nowMs) {
      emit(
        `rem:${rep.id}`,
        rep.severity === 'critical' ? 'critical' : 'high',
        'REMEDIATION_SLA_BREACH',
        rep.id,
        `Report ${rep.id} (${rep.severity}) breached remediation deadline ${rep.remediationDueAt}`
      );
    }

    // 4. 90-Day CVD Embargo Approaching (<= 14 days) or Expired
    if (rep.disclosureDueAt) {
      const daysLeft = Math.floor((Date.parse(rep.disclosureDueAt) - nowMs) / (86400 * 1000));
      if (daysLeft < 0) {
        emit(
          `embargo-expired:${rep.id}`,
          'critical',
          'CVD_EMBARGO_EXPIRED',
          rep.id,
          `Report ${rep.id} exceeded 90-day disclosure embargo (${Math.abs(daysLeft)}d overdue)`
        );
      } else if (daysLeft <= 14) {
        emit(
          `embargo-soon:${rep.id}`,
          'medium',
          'CVD_EMBARGO_APPROACHING',
          rep.id,
          `Report ${rep.id} disclosure embargo expires in ${daysLeft} day(s)`
        );
      }
    }
  }

  // 5. RFC 9116 security.txt Expiry Radar (<= 30 days)
  for (const prog of state.programs) {
    if (prog.securityTxt && prog.securityTxt.expiresAt) {
      const daysLeft = Math.floor((Date.parse(prog.securityTxt.expiresAt) - nowMs) / (86400 * 1000));
      if (daysLeft <= 30) {
        emit(
          `sectxt:${prog.id}`,
          daysLeft < 0 ? 'critical' : 'medium',
          'SECURITY_TXT_EXPIRING',
          prog.id,
          `Program "${prog.name}" RFC 9116 security.txt ${daysLeft < 0 ? 'is expired' : `expires in ${daysLeft}d`}`
        );
      }
    }
  }

  // 6. Bounty Budget Pool Low Balance (< lowBalanceAlertPct%)
  for (const pool of state.payoutBudgets) {
    const pct = pool.allocatedCents > 0 ? (pool.remainingCents / pool.allocatedCents) * 100 : 0;
    if (pct <= (pool.lowBalanceAlertPct || 15)) {
      emit(
        `budget:${pool.id}`,
        'medium',
        'BOUNTY_BUDGET_LOW',
        pool.id,
        `Budget pool "${pool.name}" has only ${pct.toFixed(1)}% remaining (${pool.remainingCents}c)`
      );
    }
  }

  appendAudit(state, {
    action: 'radar.sweep_executed',
    actor,
    resourceType: 'radar',
    resourceId: 'workspace',
    details: { newAlertsCount: newAlerts.length, totalAlerts: state.radarAlerts.length }
  });

  return {
    sweptAt: nowIso(),
    newAlertsCount: newAlerts.length,
    newAlerts,
    totalAlerts: state.radarAlerts.length
  };
}

module.exports = { runRadarSweep };
