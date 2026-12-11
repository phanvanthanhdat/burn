import { dispatchAlertWebhook } from './alert-dispatcher.js';
import { evaluateHeartbeatMonitor, executeHttpProbe, inspectTlsCertificate } from './probe-engine.js';

export class MonitorWorker {
  constructor({
    store,
    pollIntervalMs = 5000,
    fetchImpl = globalThis.fetch,
    tlsInspector = inspectTlsCertificate
  }) {
    this.store = store;
    this.pollIntervalMs = pollIntervalMs;
    this.fetchImpl = fetchImpl;
    this.tlsInspector = tlsInspector;
    this._timer = null;
    this._running = false;
  }

  start() {
    if (this._timer || this.pollIntervalMs <= 0) return;
    this._timer = setInterval(() => {
      this.tick().catch(() => {});
    }, this.pollIntervalMs);
    if (typeof this._timer.unref === 'function') {
      this._timer.unref();
    }
  }

  stop() {
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
  }

  async _dispatchAlerts(clientId, eventType, data) {
    const channels = this.store.listAlertChannels({ clientId, includeSecret: true })
      .filter((ch) => ch.enabled && (!ch.events || ch.events.includes(eventType)));

    const results = [];
    for (const ch of channels) {
      const res = await dispatchAlertWebhook({
        channel: ch,
        eventType,
        data,
        fetchImpl: this.fetchImpl
      });
      this.store.recordAlertDelivery({
        channelId: ch.id,
        channelName: ch.name,
        eventType,
        ok: res.ok,
        statusCode: res.statusCode,
        latencyMs: res.latencyMs,
        error: res.error
      });
      results.push({ channelId: ch.id, ...res });
    }
    return results;
  }

  async runProbeForMonitor(monitorId, { nowMs = Date.now(), force = false } = {}) {
    const monitor = this.store.getMonitor(monitorId);
    if (!monitor) {
      throw Object.assign(new Error('Monitor not found'), { statusCode: 404, code: 'MONITOR_NOT_FOUND' });
    }
    if (monitor.paused && !force) {
      return { skipped: true, reason: 'PAUSED', monitorId };
    }

    const inMaintenance = this.store.isMonitorInMaintenance(monitor.id, nowMs);
    let probeResult;
    if (monitor.type === 'HEARTBEAT') {
      probeResult = evaluateHeartbeatMonitor(monitor, nowMs);
    } else {
      probeResult = await executeHttpProbe(monitor, {
        allowPrivateTargets: this.store.allowPrivateTargets,
        fetchImpl: this.fetchImpl,
        tlsInspector: this.tlsInspector
      });
    }

    const check = this.store.recordCheckResult(probeResult);
    const updatedMonitor = this.store.getMonitor(monitor.id);
    const alertsTriggered = [];

    // Incident state machine with anti-flap consecutive failure threshold & maintenance suppression
    const openInc = this.store.findOpenIncidentForMonitor(monitor.id);

    if (updatedMonitor.currentStatus === 'DOWN' && !openInc) {
      if (!inMaintenance) {
        const inc = this.store.createIncident({
          clientId: updatedMonitor.clientId,
          monitorId: updatedMonitor.id,
          title: `${updatedMonitor.name} is unreachable (${check.error || 'Probe failed'})`,
          status: 'INVESTIGATING',
          impact: 'MAJOR',
          autoDetected: true,
          message: `Automated probe detected ${updatedMonitor.consecutiveFailures} consecutive failures. Last error: ${check.error || 'HTTP failure'}`
        }, 'monitor-worker');

        const eventType = updatedMonitor.type === 'HEARTBEAT' ? 'heartbeat.missed' : 'incident.opened';
        const dispatched = await this._dispatchAlerts(updatedMonitor.clientId, eventType, {
          incident: inc,
          monitor: { id: updatedMonitor.id, name: updatedMonitor.name, type: updatedMonitor.type, url: updatedMonitor.url },
          check
        });
        alertsTriggered.push({ eventType, count: dispatched.length });
      }
    } else if (updatedMonitor.currentStatus === 'UP' && openInc && openInc.autoDetected) {
      const resolved = this.store.addIncidentUpdate(openInc.id, {
        status: 'RESOLVED',
        message: `Automated probe confirmed recovery (HTTP ${check.statusCode || 200}, ${check.latencyMs}ms).`
      }, 'monitor-worker');
      const dispatched = await this._dispatchAlerts(updatedMonitor.clientId, 'incident.resolved', {
        incident: resolved,
        monitor: { id: updatedMonitor.id, name: updatedMonitor.name, type: updatedMonitor.type }
      });
      alertsTriggered.push({ eventType: 'incident.resolved', count: dispatched.length });
    }

    // SSL expiry warning dispatch
    if (check.ssl && check.ssl.ok && check.ssl.daysRemaining <= (updatedMonitor.sslWarnDays || 14)) {
      const dispatched = await this._dispatchAlerts(updatedMonitor.clientId, 'ssl.expiring', {
        monitor: { id: updatedMonitor.id, name: updatedMonitor.name, url: updatedMonitor.url },
        ssl: check.ssl
      });
      alertsTriggered.push({ eventType: 'ssl.expiring', count: dispatched.length });
    }

    return {
      monitor: updatedMonitor,
      check,
      inMaintenance,
      alertsTriggered
    };
  }

  async tick({ forceAll = false, nowMs = Date.now() } = {}) {
    if (this._running) return { skipped: true, reason: 'ALREADY_RUNNING' };
    this._running = true;
    const probed = [];
    try {
      for (const monitor of this.store.state.monitors) {
        if (monitor.paused && !forceAll) continue;
        const lastMs = monitor.lastCheckedAt ? Date.parse(monitor.lastCheckedAt) : 0;
        const due = forceAll || (nowMs - lastMs) >= (monitor.intervalSec || 60) * 1000;
        if (!due) continue;
        const res = await this.runProbeForMonitor(monitor.id, { nowMs, force: forceAll });
        probed.push(res);
      }
      return { processed: probed.length, results: probed };
    } finally {
      this._running = false;
    }
  }
}
