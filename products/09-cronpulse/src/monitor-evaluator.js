import { computeNextExpectedAt } from './cron-parser.js';
import { computeDurationStats, evaluateRunAnomalies } from './anomaly-engine.js';
import { dispatchEventWebhooks } from './webhook-dispatcher.js';

/**
 * Checks if a monitor is currently suppressed by any active maintenance window at `nowMs`.
 */
export function findActiveMaintenanceWindow(store, monitor, nowMs = Date.now()) {
  const windows = store.listMaintenanceWindows();
  for (const win of windows) {
    if (!win.enabled) continue;
    const startMs = new Date(win.startsAt).getTime();
    const endMs = new Date(win.endsAt).getTime();
    if (!Number.isFinite(startMs) || !Number.isFinite(endMs)) continue;
    if (nowMs < startMs || nowMs > endMs) continue;

    if (win.scope === 'all') return win;
    if (win.scope === 'environment' && win.environment === monitor.environment) return win;
    if (win.scope === 'monitor' && Array.isArray(win.monitorIds) && win.monitorIds.includes(monitor.id)) return win;
    if (win.scope === 'tag' && Array.isArray(win.tags) && Array.isArray(monitor.tags)) {
      if (monitor.tags.some((t) => win.tags.includes(t))) return win;
    }
  }
  return null;
}

/**
 * Evaluates all monitors for Missed Runs (Dead-Man's-Switch) and Runaway Stuck Jobs.
 * Deterministic when passed explicit `now` timestamp.
 */
export class MonitorEvaluator {
  constructor(store, { sseHub = null, allowPrivateWebhooks = false, sweepIntervalMs = 15_000 } = {}) {
    this.store = store;
    this.sseHub = sseHub;
    this.allowPrivateWebhooks = allowPrivateWebhooks;
    this.sweepIntervalMs = sweepIntervalMs;
    this.timer = null;
  }

  start() {
    if (this.timer) return;
    this.timer = setInterval(() => {
      this.evaluateAll(Date.now()).catch(() => {});
    }, this.sweepIntervalMs);
    if (typeof this.timer.unref === 'function') this.timer.unref();
  }

  stop() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async _emitIncidentAndAlert(eventType, monitor, incident, extra = {}) {
    if (this.sseHub) {
      this.sseHub.broadcast(eventType, {
        monitorId: monitor.id,
        monitorName: monitor.name,
        status: monitor.status,
        incident,
        ...extra
      }, monitor.environment);
    }
    return dispatchEventWebhooks(
      this.store,
      eventType,
      {
        monitor: {
          id: monitor.id,
          name: monitor.name,
          slug: monitor.slug,
          environment: monitor.environment,
          status: monitor.status,
          schedule: monitor.scheduleType === 'interval' ? `every ${monitor.intervalSec}s` : monitor.cronExpression
        },
        incident,
        ...extra
      },
      { allowPrivate: this.allowPrivateWebhooks }
    );
  }

  /**
   * Handles incoming ping events: 'start', 'complete' (default), 'fail', 'log'.
   */
  async ingestPing(monitor, {
    event = 'complete',
    runId = null,
    exitCode = null,
    durationMs = null,
    output = '',
    host = '',
    nowMs = Date.now(),
    actor = 'ping'
  } = {}) {
    const nowIso = new Date(nowMs).toISOString();
    const alertsTriggered = [];

    if (monitor.paused) {
      return {
        monitor,
        run: null,
        anomalies: [],
        incident: null,
        ignored: true,
        reason: 'Monitor is paused'
      };
    }

    // 1. LOG APPEND ONLY
    if (event === 'log') {
      const targetRun = (runId && this.store.findRunById(runId)) || this.store.findActiveRun(monitor.id);
      if (targetRun) {
        const updatedRun = this.store.appendRunOutput(targetRun.id, output);
        if (this.sseHub) {
          this.sseHub.broadcast('ping.log', { monitorId: monitor.id, runId: updatedRun.id, timestamp: nowIso }, monitor.environment);
        }
        return { monitor, run: updatedRun, anomalies: [], incident: null };
      }
      // If no active run, record a lightweight log run note
      const logRun = this.store.recordRun({
        monitorId: monitor.id,
        status: 'log',
        startedAt: nowIso,
        finishedAt: nowIso,
        durationMs: 0,
        exitCode: 0,
        output: String(output || '').slice(-8192),
        host
      });
      return { monitor, run: logRun, anomalies: [], incident: null };
    }

    // 2. START SIGNAL
    if (event === 'start') {
      const existingActive = this.store.findActiveRun(monitor.id);
      let overlapIncident = null;

      if (existingActive && !monitor.allowOverlap) {
        overlapIncident = this.store.openOrUpdateIncident({
          monitorId: monitor.id,
          monitorName: monitor.name,
          environment: monitor.environment,
          type: 'OVERLAP_DETECTED',
          severity: 'high',
          summary: `Concurrent execution overlap detected while run ${existingActive.id} is still RUNNING`,
          details: { activeRunId: existingActive.id, activeStartedAt: existingActive.startedAt, host },
          nowIso
        });
        this.store.appendAudit({
          actor,
          action: 'incident.overlap',
          resourceType: 'monitor',
          resourceId: monitor.id,
          summary: `Overlap detected on "${monitor.name}" (active run ${existingActive.id})`
        });
      }

      const run = this.store.recordRun({
        id: runId || undefined,
        monitorId: monitor.id,
        status: 'running',
        startedAt: nowIso,
        finishedAt: null,
        durationMs: null,
        exitCode: null,
        output: String(output || '').slice(-8192),
        host
      });

      const updatedMon = this.store.updateMonitorRuntime(monitor.id, {
        status: overlapIncident ? 'anomaly' : 'running',
        lastPingAt: nowIso,
        lastStartedAt: nowIso,
        activeRunId: run.id
      });

      if (this.sseHub) {
        this.sseHub.broadcast('ping.start', {
          monitorId: updatedMon.id,
          monitorName: updatedMon.name,
          status: updatedMon.status,
          runId: run.id,
          overlap: Boolean(overlapIncident)
        }, updatedMon.environment);
      }

      if (overlapIncident && overlapIncident._isNew) {
        const deliveries = await this._emitIncidentAndAlert('incident.opened', updatedMon, overlapIncident);
        alertsTriggered.push(...deliveries);
      }

      return { monitor: updatedMon, run, anomalies: overlapIncident ? [{ type: 'OVERLAP_DETECTED', severity: 'high', message: overlapIncident.summary }] : [], incident: overlapIncident, alertsTriggered };
    }

    // 3. COMPLETE or FAIL SIGNAL
    const parsedExit = exitCode !== null && exitCode !== undefined && exitCode !== '' ? Number(exitCode) : (event === 'fail' ? 1 : 0);
    const isFailure = event === 'fail' || (Number.isFinite(parsedExit) && parsedExit !== 0);

    const activeRun = (runId && this.store.findRunById(runId)) || this.store.findActiveRun(monitor.id);
    let computedDuration = durationMs !== null && durationMs !== undefined && durationMs !== '' ? Number(durationMs) : null;
    if (computedDuration === null && activeRun && activeRun.startedAt) {
      computedDuration = Math.max(0, nowMs - new Date(activeRun.startedAt).getTime());
    }
    if (computedDuration === null) computedDuration = 0;

    // Historical durations BEFORE recording current run (for unbiased baseline comparison)
    const historicalDurations = this.store
      .listRunsForMonitor(monitor.id, 60)
      .filter((r) => r.status === 'success' && typeof r.durationMs === 'number' && r.durationMs >= 0)
      .map((r) => r.durationMs);

    const combinedOutput = activeRun && activeRun.output
      ? `${activeRun.output}\n${String(output || '')}`.trim().slice(-8192)
      : String(output || '').slice(-8192);

    const anomalyResult = isFailure
      ? { anomalous: false, anomalies: [], baseline: computeDurationStats(historicalDurations) }
      : evaluateRunAnomalies(monitor, { durationMs: computedDuration, output: combinedOutput }, historicalDurations);

    const runStatus = isFailure ? 'failed' : (anomalyResult.anomalous ? 'anomaly' : 'success');

    const finalizedRun = activeRun
      ? this.store.finishRun(activeRun.id, {
          status: runStatus,
          finishedAt: nowIso,
          durationMs: Math.round(computedDuration),
          exitCode: Number.isFinite(parsedExit) ? parsedExit : (isFailure ? 1 : 0),
          output: combinedOutput,
          anomalies: anomalyResult.anomalies,
          host: host || activeRun.host
        })
      : this.store.recordRun({
          id: runId || undefined,
          monitorId: monitor.id,
          status: runStatus,
          startedAt: new Date(nowMs - Math.round(computedDuration)).toISOString(),
          finishedAt: nowIso,
          durationMs: Math.round(computedDuration),
          exitCode: Number.isFinite(parsedExit) ? parsedExit : (isFailure ? 1 : 0),
          output: combinedOutput,
          anomalies: anomalyResult.anomalies,
          host
        });

    const nextExpectedAt = computeNextExpectedAt(monitor, new Date(nowMs));
    const consecutiveFailures = isFailure ? (monitor.consecutiveFailures || 0) + 1 : 0;
    const failureThreshold = Math.max(1, Number(monitor.failureThreshold) || 1);

    let newStatus = 'up';
    let incident = null;
    let resolvedIncidents = [];

    if (isFailure) {
      newStatus = consecutiveFailures >= failureThreshold ? 'down' : 'degraded';
      if (consecutiveFailures >= failureThreshold) {
        const maint = findActiveMaintenanceWindow(this.store, monitor, nowMs);
        if (!maint) {
          incident = this.store.openOrUpdateIncident({
            monitorId: monitor.id,
            monitorName: monitor.name,
            environment: monitor.environment,
            type: 'EXIT_NONZERO',
            severity: 'critical',
            summary: `Job "${monitor.name}" failed with exit code ${finalizedRun.exitCode} (consecutive failures: ${consecutiveFailures})`,
            details: { runId: finalizedRun.id, exitCode: finalizedRun.exitCode, durationMs: finalizedRun.durationMs, outputPreview: combinedOutput.slice(-400) },
            nowIso
          });
          this.store.appendAudit({
            actor,
            action: 'incident.failed_run',
            resourceType: 'monitor',
            resourceId: monitor.id,
            summary: `Job "${monitor.name}" reported failure (exit=${finalizedRun.exitCode})`
          });
        }
      }
    } else if (anomalyResult.anomalous) {
      newStatus = 'anomaly';
      // Clean execution resolves dead-man/failure outages even if duration anomaly occurred
      resolvedIncidents = this.store.resolveOpenIncidentsForMonitor(monitor.id, ['MISSED_RUN', 'EXIT_NONZERO', 'RUNAWAY_TIMEOUT', 'OVERLAP_DETECTED'], nowIso, `Recovered via run ${finalizedRun.id}`);

      const maint = findActiveMaintenanceWindow(this.store, monitor, nowMs);
      if (!maint) {
        const primary = anomalyResult.anomalies[0];
        incident = this.store.openOrUpdateIncident({
          monitorId: monitor.id,
          monitorName: monitor.name,
          environment: monitor.environment,
          type: primary.type,
          severity: primary.severity || 'medium',
          summary: `Anomaly on "${monitor.name}": ${primary.message}`,
          details: { runId: finalizedRun.id, anomalies: anomalyResult.anomalies, baseline: anomalyResult.baseline },
          nowIso
        });
        this.store.appendAudit({
          actor,
          action: 'incident.anomaly',
          resourceType: 'monitor',
          resourceId: monitor.id,
          summary: `Runtime anomaly (${primary.type}) detected on "${monitor.name}"`
        });
      }
    } else {
      newStatus = 'up';
      resolvedIncidents = this.store.resolveOpenIncidentsForMonitor(
        monitor.id,
        ['MISSED_RUN', 'EXIT_NONZERO', 'RUNAWAY_TIMEOUT', 'OVERLAP_DETECTED', 'DURATION_SPIKE', 'DURATION_DROP', 'MAX_DURATION_EXCEEDED', 'MIN_DURATION_VIOLATION', 'MISSING_EXPECTED_OUTPUT', 'FORBIDDEN_OUTPUT_MATCH'],
        nowIso,
        `Recovered cleanly via run ${finalizedRun.id} (${finalizedRun.durationMs}ms)`
      );
    }

    // Recompute updated stats including new run if healthy
    const allSuccessDurations = this.store
      .listRunsForMonitor(monitor.id, 60)
      .filter((r) => r.status === 'success' && typeof r.durationMs === 'number')
      .map((r) => r.durationMs);
    const updatedStats = computeDurationStats(allSuccessDurations);

    const updatedMon = this.store.updateMonitorRuntime(monitor.id, {
      status: newStatus,
      lastPingAt: nowIso,
      lastCompletedAt: isFailure ? monitor.lastCompletedAt : nowIso,
      lastDurationMs: finalizedRun.durationMs,
      lastExitCode: finalizedRun.exitCode,
      nextExpectedAt,
      activeRunId: null,
      consecutiveFailures,
      baselineStats: updatedStats
    });

    if (this.sseHub) {
      this.sseHub.broadcast(isFailure ? 'ping.fail' : 'ping.complete', {
        monitorId: updatedMon.id,
        monitorName: updatedMon.name,
        status: updatedMon.status,
        run: finalizedRun,
        anomalies: anomalyResult.anomalies
      }, updatedMon.environment);
    }

    for (const resInc of resolvedIncidents) {
      this.store.appendAudit({
        actor,
        action: 'incident.resolved',
        resourceType: 'incident',
        resourceId: resInc.id,
        summary: `Auto-resolved ${resInc.type} on "${updatedMon.name}" (MTTR ${resInc.mttrSec}s)`
      });
      const deliveries = await this._emitIncidentAndAlert('incident.resolved', updatedMon, resInc);
      alertsTriggered.push(...deliveries);
    }

    if (incident && incident._isNew) {
      const evType = isFailure ? 'incident.opened' : 'anomaly.detected';
      const deliveries = await this._emitIncidentAndAlert(evType, updatedMon, incident, { anomalies: anomalyResult.anomalies });
      alertsTriggered.push(...deliveries);
    }

    return {
      monitor: updatedMon,
      run: finalizedRun,
      anomalies: anomalyResult.anomalies,
      incident,
      resolvedIncidents,
      alertsTriggered
    };
  }

  /**
   * Sweeps all active monitors for Missed Runs (Dead-Man's-Switch) and Runaway Stuck Jobs.
   */
  async evaluateAll(nowMs = Date.now()) {
    const nowIso = new Date(nowMs).toISOString();
    const monitors = this.store.listMonitors();
    const report = {
      evaluatedAt: nowIso,
      checked: 0,
      missed: [],
      runaway: [],
      suppressedByMaintenance: [],
      alertsTriggered: []
    };

    for (const monitor of monitors) {
      if (monitor.paused) continue;
      report.checked += 1;

      const activeMaint = findActiveMaintenanceWindow(this.store, monitor, nowMs);

      // 1. Check Runaway / Stuck Job
      if (monitor.activeRunId && monitor.maxRunDurationSec > 0) {
        const activeRun = this.store.findRunById(monitor.activeRunId);
        if (activeRun && activeRun.status === 'running') {
          const elapsedSec = (nowMs - new Date(activeRun.startedAt).getTime()) / 1000;
          if (elapsedSec > monitor.maxRunDurationSec) {
            if (activeMaint) {
              report.suppressedByMaintenance.push({ monitorId: monitor.id, reason: 'RUNAWAY_TIMEOUT', windowId: activeMaint.id, windowName: activeMaint.name });
            } else {
              const inc = this.store.openOrUpdateIncident({
                monitorId: monitor.id,
                monitorName: monitor.name,
                environment: monitor.environment,
                type: 'RUNAWAY_TIMEOUT',
                severity: 'critical',
                summary: `Job "${monitor.name}" exceeded max runtime ${monitor.maxRunDurationSec}s (running for ${Math.round(elapsedSec)}s)`,
                details: { runId: activeRun.id, elapsedSec: Math.round(elapsedSec), maxRunDurationSec: monitor.maxRunDurationSec },
                nowIso
              });
              const updatedMon = this.store.updateMonitorRuntime(monitor.id, { status: 'down' });
              report.runaway.push({ monitorId: monitor.id, incidentId: inc.id, elapsedSec: Math.round(elapsedSec) });
              if (inc._isNew) {
                this.store.appendAudit({
                  actor: 'evaluator',
                  action: 'incident.runaway',
                  resourceType: 'monitor',
                  resourceId: monitor.id,
                  summary: `Runaway timeout detected on "${monitor.name}" (${Math.round(elapsedSec)}s > ${monitor.maxRunDurationSec}s)`
                });
                const deliveries = await this._emitIncidentAndAlert('incident.opened', updatedMon, inc);
                report.alertsTriggered.push(...deliveries);
              }
            }
          }
        }
      }

      // 2. Check Missed Schedule / Dead-Man's-Switch
      if (monitor.nextExpectedAt && monitor.status !== 'running') {
        const expectedMs = new Date(monitor.nextExpectedAt).getTime();
        const graceMs = Math.max(0, Number(monitor.gracePeriodSec) || 60) * 1000;
        const deadlineMs = expectedMs + graceMs;

        if (nowMs > deadlineMs) {
          const overdueSec = Math.round((nowMs - expectedMs) / 1000);
          if (activeMaint) {
            this.store.updateMonitorRuntime(monitor.id, { status: 'maintenance' });
            report.suppressedByMaintenance.push({ monitorId: monitor.id, reason: 'MISSED_RUN', windowId: activeMaint.id, windowName: activeMaint.name, overdueSec });
            continue;
          }

          const inc = this.store.openOrUpdateIncident({
            monitorId: monitor.id,
            monitorName: monitor.name,
            environment: monitor.environment,
            type: 'MISSED_RUN',
            severity: 'critical',
            summary: `Dead-man's-switch triggered: "${monitor.name}" missed expected check-in by ${overdueSec}s (grace ${monitor.gracePeriodSec}s)`,
            details: { nextExpectedAt: monitor.nextExpectedAt, gracePeriodSec: monitor.gracePeriodSec, overdueSec },
            nowIso
          });
          const updatedMon = this.store.updateMonitorRuntime(monitor.id, { status: 'down' });
          report.missed.push({ monitorId: monitor.id, incidentId: inc.id, overdueSec });

          if (inc._isNew) {
            this.store.appendAudit({
              actor: 'evaluator',
              action: 'incident.missed_run',
              resourceType: 'monitor',
              resourceId: monitor.id,
              summary: `Missed scheduled run on "${monitor.name}" (overdue ${overdueSec}s)`
            });
            const deliveries = await this._emitIncidentAndAlert('incident.opened', updatedMon, inc);
            report.alertsTriggered.push(...deliveries);
          }
        } else if (nowMs > expectedMs && monitor.status === 'up') {
          // Inside grace period — mark as 'late' warning without opening incident yet
          this.store.updateMonitorRuntime(monitor.id, { status: 'late' });
        }
      }
    }

    return report;
  }
}

/**
 * Computes workspace-level KPIs and per-monitor reliability statistics.
 */
export function computeWorkspaceMetrics(store) {
  const monitors = store.listMonitors();
  const runs = store.listAllRuns();
  const incidents = store.listIncidents();

  const statusCounts = { up: 0, running: 0, late: 0, anomaly: 0, degraded: 0, down: 0, paused: 0, maintenance: 0, pending: 0 };
  for (const m of monitors) {
    const key = m.paused ? 'paused' : (statusCounts[m.status] !== undefined ? m.status : 'pending');
    statusCounts[key] += 1;
  }

  const finishedRuns = runs.filter((r) => r.status !== 'running' && r.status !== 'log');
  const successfulRuns = finishedRuns.filter((r) => r.status === 'success' || r.status === 'anomaly');
  const failedRuns = finishedRuns.filter((r) => r.status === 'failed');
  const anomalyRuns = finishedRuns.filter((r) => r.status === 'anomaly');

  const openIncidents = incidents.filter((i) => i.status === 'open');
  const resolvedIncidents = incidents.filter((i) => i.status === 'resolved' && typeof i.mttrSec === 'number');
  const avgMttrSec = resolvedIncidents.length
    ? Math.round(resolvedIncidents.reduce((s, i) => s + i.mttrSec, 0) / resolvedIncidents.length)
    : 0;

  const successRatePct = finishedRuns.length
    ? Number(((successfulRuns.length / finishedRuns.length) * 100).toFixed(2))
    : 100;

  return {
    totalMonitors: monitors.length,
    statusCounts,
    totalRuns: finishedRuns.length,
    successfulRuns: successfulRuns.length,
    failedRuns: failedRuns.length,
    anomalyRuns: anomalyRuns.length,
    successRatePct,
    openIncidents: openIncidents.length,
    totalIncidents: incidents.length,
    avgMttrSec
  };
}
