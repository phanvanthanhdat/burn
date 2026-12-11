import { csvSafeCell, escapeHtml, verifyAuditChain } from './security.js';
import { computeSlaAndReliabilityMetrics } from './escalation-engine.js';

export function exportIncidentsCsvBuffer(state) {
  const servicesMap = new Map((state.services || []).map((s) => [s.id, s.name]));
  const headers = [
    'IncidentKey',
    'Severity',
    'Status',
    'Service',
    'Title',
    'Source',
    'DedupKey',
    'AlertCount',
    'TriggeredAt',
    'AcknowledgedAt',
    'ResolvedAt',
    'MTTA_Sec',
    'MTTR_Sec',
    'AutoResolved',
    'PostmortemId'
  ];

  const rows = [headers.map(csvSafeCell).join(',')];
  for (const inc of state.incidents || []) {
    rows.push(
      [
        inc.incidentKey,
        inc.severity,
        inc.status,
        servicesMap.get(inc.serviceId) || inc.serviceId,
        inc.title,
        inc.source,
        inc.dedupKey,
        inc.alertCount,
        inc.triggeredAt,
        inc.acknowledgedAt || '',
        inc.resolvedAt || '',
        inc.mttaSeconds ?? '',
        inc.mttrSeconds ?? '',
        inc.autoResolved ? 'true' : 'false',
        inc.postmortemId || ''
      ]
        .map(csvSafeCell)
        .join(',')
    );
  }
  const csvText = `${rows.join('\r\n')}\r\n`;
  return Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(csvText, 'utf8')]);
}

export function exportSlaReportHtml(state) {
  const metrics = computeSlaAndReliabilityMetrics(state);
  const auditCheck = verifyAuditChain(state.auditLog);
  const servicesMap = new Map((state.services || []).map((s) => [s.id, s.name]));

  const sevRows = Object.entries(metrics.bySeverity)
    .map(
      ([sev, d]) =>
        `<tr><td><strong>${escapeHtml(sev)}</strong></td><td>${d.total}</td><td>${d.open}</td><td>${d.ackBreaches}</td><td>${d.resolveBreaches}</td></tr>`
    )
    .join('');

  const burnoutRows = metrics.responderLoad
    .map(
      (r) =>
        `<tr><td>${escapeHtml(r.name)}</td><td>${r.incidentsHandled}</td><td>${r.pagesReceived}</td><td>${r.offHoursPages}</td><td><strong>${escapeHtml(r.burnoutRisk.toUpperCase())}</strong></td></tr>`
    )
    .join('');

  const incRows = (state.incidents || [])
    .slice(-30)
    .reverse()
    .map(
      (inc) =>
        `<tr><td class="mono">${escapeHtml(inc.incidentKey)}</td><td>${escapeHtml(inc.severity)}</td><td>${escapeHtml(inc.status.toUpperCase())}</td><td>${escapeHtml(servicesMap.get(inc.serviceId) || inc.serviceId)}</td><td>${escapeHtml(inc.title)}</td><td>${inc.alertCount}</td><td>${inc.mttaSeconds ?? '-'}s</td><td>${inc.mttrSeconds ?? '-'}s</td></tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>IncidentDock — SRE Reliability &amp; SLA Executive Report</title>
<style>
  @page { size: A4; margin: 14mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #0f172a; line-height: 1.45; max-width: 860px; margin: 0 auto; padding: 24px; }
  header { border-bottom: 2px solid #0f172a; padding-bottom: 12px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: flex-end; }
  h1 { font-size: 20px; margin: 0; }
  h2 { font-size: 14px; text-transform: uppercase; letter-spacing: 0.05em; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; margin-top: 22px; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; }
  .kpi { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px; }
  .kpi .label { font-size: 10px; text-transform: uppercase; color: #64748b; }
  .kpi .val { font-size: 20px; font-weight: 700; margin-top: 2px; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 11.5px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 7px; text-align: left; }
  th { background: #f1f5f9; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  footer { margin-top: 24px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 8px; }
</style>
</head>
<body>
  <header>
    <div>
      <h1>IncidentDock &mdash; SRE Reliability &amp; SLA Executive Report</h1>
      <div style="font-size:12px;color:#475569;">Generated: ${escapeHtml(new Date().toISOString())}</div>
    </div>
    <div style="font-size:11px;text-align:right;">
      Audit Chain: <strong>${auditCheck.valid ? 'VERIFIED' : 'TAMPERED'}</strong> (${auditCheck.checked} events)
    </div>
  </header>

  <section class="kpis">
    <div class="kpi"><div class="label">Ack SLA Compliance</div><div class="val">${metrics.ackSlaCompliancePct}%</div></div>
    <div class="kpi"><div class="label">Resolve SLA Compliance</div><div class="val">${metrics.resolveSlaCompliancePct}%</div></div>
    <div class="kpi"><div class="label">Avg MTTA / MTTR</div><div class="val">${metrics.mttaSecondsAvg}s / ${metrics.mttrSecondsAvg}s</div></div>
    <div class="kpi"><div class="label">Alert Noise Reduction</div><div class="val">${metrics.noiseReductionPct}%</div></div>
  </section>

  <h2>SLA Performance by Severity</h2>
  <table>
    <thead><tr><th>Severity</th><th>Total</th><th>Open</th><th>Ack Breaches</th><th>Resolve Breaches</th></tr></thead>
    <tbody>${sevRows}</tbody>
  </table>

  <h2>On-Call Fairness &amp; Responder Load</h2>
  <table>
    <thead><tr><th>Responder</th><th>Incidents</th><th>Pages Received</th><th>Off-Hours Pages</th><th>Burnout Risk</th></tr></thead>
    <tbody>${burnoutRows || '<tr><td colspan="5">No responders</td></tr>'}</tbody>
  </table>

  <h2>Recent Incidents</h2>
  <table>
    <thead><tr><th>Key</th><th>Sev</th><th>Status</th><th>Service</th><th>Title</th><th>Alerts</th><th>MTTA</th><th>MTTR</th></tr></thead>
    <tbody>${incRows || '<tr><td colspan="8">No incidents recorded</td></tr>'}</tbody>
  </table>

  <footer>IncidentDock Self-Hosted On-Call &amp; Escalation Studio &bull; Zero-Dependency Commercial Edition</footer>
</body>
</html>`;
}

export function exportPrometheusMetrics(state) {
  const m = computeSlaAndReliabilityMetrics(state);
  const audit = verifyAuditChain(state.auditLog);
  const lines = [
    '# HELP incidentdock_incidents_total Total incidents tracked',
    '# TYPE incidentdock_incidents_total counter',
    `incidentdock_incidents_total ${m.totalIncidents}`,
    '# HELP incidentdock_incidents_open Currently open incidents',
    '# TYPE incidentdock_incidents_open gauge',
    `incidentdock_incidents_open ${m.openCount}`,
    `incidentdock_incidents_triggered ${m.triggeredCount}`,
    `incidentdock_incidents_acknowledged ${m.acknowledgedCount}`,
    '# HELP incidentdock_alerts_ingested_total Total raw alerts ingested',
    '# TYPE incidentdock_alerts_ingested_total counter',
    `incidentdock_alerts_ingested_total ${m.alertsIngested}`,
    `incidentdock_alerts_deduplicated_total ${m.alertsDeduplicated}`,
    `incidentdock_alerts_suppressed_total ${m.alertsSuppressed}`,
    '# HELP incidentdock_noise_reduction_percent Alert noise reduction percentage',
    '# TYPE incidentdock_noise_reduction_percent gauge',
    `incidentdock_noise_reduction_percent ${m.noiseReductionPct}`,
    '# HELP incidentdock_mtta_seconds_avg Average Mean Time to Acknowledge in seconds',
    '# TYPE incidentdock_mtta_seconds_avg gauge',
    `incidentdock_mtta_seconds_avg ${m.mttaSecondsAvg}`,
    '# HELP incidentdock_mttr_seconds_avg Average Mean Time to Resolve in seconds',
    '# TYPE incidentdock_mttr_seconds_avg gauge',
    `incidentdock_mttr_seconds_avg ${m.mttrSecondsAvg}`,
    '# HELP incidentdock_sla_ack_breaches_total Total acknowledgment SLA breaches',
    '# TYPE incidentdock_sla_ack_breaches_total counter',
    `incidentdock_sla_ack_breaches_total ${m.ackSlaBreaches}`,
    `incidentdock_sla_resolve_breaches_total ${m.resolveSlaBreaches}`,
    '# HELP incidentdock_escalations_total Total escalation steps fired',
    '# TYPE incidentdock_escalations_total counter',
    `incidentdock_escalations_total ${m.escalationsTriggered}`,
    '# HELP incidentdock_audit_chain_valid Whether SHA-256 audit ledger passes integrity check (1=valid, 0=tampered)',
    '# TYPE incidentdock_audit_chain_valid gauge',
    `incidentdock_audit_chain_valid ${audit.valid ? 1 : 0}`
  ];
  for (const [sev, stats] of Object.entries(m.bySeverity)) {
    lines.push(`incidentdock_incidents_by_severity_open{severity="${sev}"} ${stats.open}`);
  }
  return `${lines.join('\n')}\n`;
}

export function exportForensicBundle(state) {
  const auditVerification = verifyAuditChain(state.auditLog);
  const metrics = computeSlaAndReliabilityMetrics(state);
  return {
    exportedAt: new Date().toISOString(),
    product: 'IncidentDock',
    schemaVersion: state.schemaVersion,
    auditVerification,
    metrics,
    teams: state.teams,
    responders: state.responders,
    services: state.services,
    schedules: state.schedules,
    overrides: state.overrides,
    escalationPolicies: state.escalationPolicies,
    routingRules: state.routingRules,
    maintenanceWindows: state.maintenanceWindows,
    incidents: state.incidents,
    postmortems: state.postmortems,
    webhooks: (state.webhooks || []).map(({ secret, previousSecret, ...safe }) => safe),
    auditLog: state.auditLog
  };
}
