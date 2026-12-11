'use strict';

const { randomId } = require('./security');
const { normalizeActor } = require('./store');
const { classifyRunbookFreshness } = require('./radar-engine');

function evaluateReadinessGate(store, input = {}, actor = 'system') {
  const environment = String(input.environment || 'prod').toLowerCase();
  const serviceKey = input.serviceId || input.serviceSlug || input.service || null;
  const requireFresh = input.requireFresh !== false;
  const blockOnActiveIncident = input.blockOnActiveIncident !== false;
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();

  const blockers = [];
  const warnings = [];

  if (store.state.workspace.globalExecutionFreeze) {
    blockers.push({
      code: 'GLOBAL_EXECUTION_FROZEN',
      severity: 'critical',
      message: `Workspace execution/change freeze is active: ${store.state.workspace.globalExecutionFreezeReason || 'Freeze enabled'}`,
    });
  }

  let servicesToCheck = store.state.services || [];
  let matchedService = null;
  if (serviceKey) {
    matchedService = servicesToCheck.find((s) => s.id === serviceKey || s.slug === serviceKey);
    if (!matchedService) {
      blockers.push({
        code: 'UNKNOWN_SERVICE',
        severity: 'critical',
        message: `Service '${serviceKey}' is not registered in RunbookForge`,
      });
      servicesToCheck = [];
    } else {
      servicesToCheck = [matchedService];
    }
  }

  const warningDays = store.state.workspace.expiringWarningDays || 14;
  let evaluatedRunbooks = 0;

  for (const svc of servicesToCheck) {
    const svcRunbooks = (store.state.runbooks || []).filter(
      (r) => r.serviceId === svc.id && r.status === 'published' && r.environments.includes(environment)
    );
    evaluatedRunbooks += svcRunbooks.length;

    if (svcRunbooks.length === 0) {
      blockers.push({
        code: 'MISSING_SERVICE_RUNBOOK',
        severity: 'critical',
        serviceSlug: svc.slug,
        message: `Service '${svc.slug}' (${svc.tier}) has no published runbook for environment '${environment}'`,
      });
      continue;
    }

    const sev1Runbooks = svcRunbooks.filter((r) => r.severityLevels.includes('sev1'));
    if (environment === 'prod' && (svc.tier === 'tier0' || svc.tier === 'tier1') && sev1Runbooks.length === 0) {
      blockers.push({
        code: 'MISSING_SEV1_COVERAGE',
        severity: 'high',
        serviceSlug: svc.slug,
        message: `Production ${svc.tier} service '${svc.slug}' lacks a published SEV1 incident runbook`,
      });
    }

    for (const rb of svcRunbooks) {
      if (rb.lint && rb.lint.errorCount > 0) {
        blockers.push({
          code: 'CRITICAL_LINT_VIOLATION',
          severity: 'critical',
          serviceSlug: svc.slug,
          runbookSlug: rb.slug,
          message: `Runbook '${rb.slug}' has ${rb.lint.errorCount} unresolved static safety lint errors`,
        });
      }

      const fresh = classifyRunbookFreshness(rb, nowMs, warningDays);
      if (requireFresh && (fresh.status === 'stale' || fresh.status === 'critically_stale')) {
        if (environment === 'prod' && (svc.tier === 'tier0' || svc.tier === 'tier1' || fresh.status === 'critically_stale')) {
          blockers.push({
            code: 'STALE_CRITICAL_RUNBOOK',
            severity: fresh.status === 'critically_stale' ? 'critical' : 'high',
            serviceSlug: svc.slug,
            runbookSlug: rb.slug,
            overdueDays: fresh.overdueDays,
            message: `Runbook '${rb.slug}' for '${svc.slug}' is ${fresh.status} (${fresh.overdueDays}d overdue)`,
          });
        } else {
          warnings.push({
            code: 'STALE_NON_CRITICAL_RUNBOOK',
            severity: 'medium',
            serviceSlug: svc.slug,
            runbookSlug: rb.slug,
            overdueDays: fresh.overdueDays,
            message: `Runbook '${rb.slug}' is ${fresh.status} (${fresh.overdueDays}d overdue)`,
          });
        }
      } else if (fresh.status === 'expiring_soon') {
        warnings.push({
          code: 'RUNBOOK_EXPIRING_SOON',
          severity: 'low',
          serviceSlug: svc.slug,
          runbookSlug: rb.slug,
          daysUntilDue: fresh.daysUntilDue,
          message: `Runbook '${rb.slug}' freshness review due in ${fresh.daysUntilDue} day(s)`,
        });
      }
    }

    if (blockOnActiveIncident) {
      const activeSev1 = (store.state.executions || []).find(
        (e) =>
          e.serviceId === svc.id &&
          e.environment === environment &&
          e.status === 'in_progress' &&
          e.mode === 'live_incident' &&
          e.severity === 'sev1'
      );
      if (activeSev1) {
        blockers.push({
          code: 'ACTIVE_INCIDENT_IN_PROGRESS',
          severity: 'critical',
          serviceSlug: svc.slug,
          executionId: activeSev1.id,
          incidentId: activeSev1.incidentId,
          message: `Active SEV1 incident runbook execution (${activeSev1.incidentId}) in progress on '${svc.slug}'`,
        });
      }
    }
  }

  const allowed = blockers.length === 0;
  const evaluation = {
    id: randomId('gate_', 8),
    serviceId: matchedService ? matchedService.id : null,
    serviceSlug: matchedService ? matchedService.slug : serviceKey || 'all',
    environment,
    decision: allowed ? 'ALLOW' : 'BLOCK',
    allowed,
    statusCode: allowed ? 200 : 409,
    evaluatedRunbooks,
    blockerCount: blockers.length,
    warningCount: warnings.length,
    blockers,
    warnings,
    evaluatedBy: normalizeActor(actor),
    evaluatedAt: nowIso,
  };

  store.state.gateEvaluations.unshift(evaluation);
  if (store.state.gateEvaluations.length > 200) {
    store.state.gateEvaluations = store.state.gateEvaluations.slice(0, 200);
  }
  store.appendAudit('gate.evaluated', actor, {
    gateId: evaluation.id,
    serviceSlug: evaluation.serviceSlug,
    environment,
    decision: evaluation.decision,
    blockerCount: blockers.length,
  });
  store.save();

  return evaluation;
}

module.exports = {
  evaluateReadinessGate,
};
