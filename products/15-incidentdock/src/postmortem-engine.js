import { generateId, escapeHtml, appendAuditEvent } from './security.js';

export function generatePostmortemFromIncident(state, incident, actor = 'admin', overrides = {}) {
  const existing = (state.postmortems || []).find((p) => p.incidentId === incident.id);
  if (existing) return existing;

  const service = (state.services || []).find((s) => s.id === incident.serviceId);
  const nowIso = new Date().toISOString();
  const durationMin = incident.mttrSeconds != null
    ? Math.max(1, Math.round(incident.mttrSeconds / 60))
    : Math.max(1, Math.round((Date.now() - new Date(incident.triggeredAt).getTime()) / 60_000));

  const respondersMap = new Map((state.responders || []).map((r) => [r.id, r]));
  const involvedNames = (incident.assignedResponderIds || [])
    .map((id) => respondersMap.get(id)?.name || id)
    .filter(Boolean);

  const pm = {
    id: generateId('pm'),
    incidentId: incident.id,
    incidentKey: incident.incidentKey,
    serviceId: incident.serviceId,
    serviceName: service ? service.name : incident.serviceId,
    severity: incident.severity,
    title: overrides.title || `Postmortem: ${incident.incidentKey} — ${incident.title}`,
    status: 'draft',
    createdAt: nowIso,
    updatedAt: nowIso,
    publishedAt: null,
    author: actor,
    summary: overrides.summary ||
      `On ${incident.triggeredAt.slice(0, 10)}, ${service ? service.name : incident.serviceId} experienced a ${incident.severity} incident (${incident.title}) lasting approximately ${durationMin} minutes. ${incident.alertCount} correlated alert(s) were deduplicated into ${incident.incidentKey}.`,
    impact: overrides.impact ||
      `Service ${service ? service.name : incident.serviceId} experienced degraded availability/latency for ~${durationMin} minutes. Responders involved: ${involvedNames.join(', ') || 'On-Call Team'}.`,
    rootCause: overrides.rootCause || 'Under blameless technical investigation — document the triggering change, systemic gap, and detection path.',
    contributingFactors: Array.isArray(overrides.contributingFactors)
      ? overrides.contributingFactors
      : [
          `Alert storm volume: ${incident.alertCount} alert event(s) grouped under dedup key "${incident.dedupKey}".`,
          `MTTA: ${incident.mttaSeconds != null ? `${incident.mttaSeconds}s` : 'Pending acknowledgment'} | MTTR: ${incident.mttrSeconds != null ? `${incident.mttrSeconds}s` : 'In progress'}.`
        ],
    whatWentWell: Array.isArray(overrides.whatWentWell)
      ? overrides.whatWentWell
      : [
          'Alert deduplication prevented duplicate paging fatigue.',
          'Automated escalation policy routed the incident to the active on-call responder.'
        ],
    whatWentWrong: Array.isArray(overrides.whatWentWrong)
      ? overrides.whatWentWrong
      : [
          'Pre-production guardrails did not catch the regression prior to alert firing.'
        ],
    lessonsLearned: Array.isArray(overrides.lessonsLearned)
      ? overrides.lessonsLearned
      : [
          'Add automated canary rollback & tighter synthetic SLO checks before full rollout.'
        ],
    timelineSnapshot: (incident.timeline || []).map((t) => ({
      timestamp: t.timestamp,
      type: t.type,
      actor: t.actor,
      message: t.message
    })),
    metrics: {
      triggeredAt: incident.triggeredAt,
      acknowledgedAt: incident.acknowledgedAt,
      resolvedAt: incident.resolvedAt,
      mttaSeconds: incident.mttaSeconds,
      mttrSeconds: incident.mttrSeconds,
      alertCount: incident.alertCount,
      escalationsCount: (incident.notifications || []).length
    },
    actionItems: Array.isArray(overrides.actionItems)
      ? overrides.actionItems.map((a) => ({
          id: a.id || generateId('act'),
          title: String(a.title || 'Follow-up remediation task'),
          ownerId: a.ownerId || incident.assignedResponderIds?.[0] || null,
          priority: a.priority || 'P2',
          dueDate: a.dueDate || new Date(Date.now() + 7 * 86400_000).toISOString().slice(0, 10),
          status: a.status || 'open'
        }))
      : [
          {
            id: generateId('act'),
            title: `Add regression test and runbook link for "${incident.title}"`,
            ownerId: incident.assignedResponderIds?.[0] || null,
            priority: incident.severity === 'P1' ? 'P1' : 'P2',
            dueDate: new Date(Date.now() + 7 * 86400_000).toISOString().slice(0, 10),
            status: 'open'
          }
        ]
  };

  state.postmortems.push(pm);
  incident.postmortemId = pm.id;

  appendAuditEvent(state, {
    action: 'postmortem.created',
    actor,
    resourceType: 'postmortem',
    resourceId: pm.id,
    details: { incidentId: incident.id, incidentKey: incident.incidentKey },
    timestamp: nowIso
  });

  return pm;
}

export function exportPostmortemMarkdown(pm, respondersMap = null) {
  const ownerName = (id) => (id && respondersMap?.get(id)?.name) || id || 'Unassigned';
  const lines = [
    `# ${pm.title}`,
    '',
    `- **Incident Key:** ${pm.incidentKey}`,
    `- **Service:** ${pm.serviceName}`,
    `- **Severity:** ${pm.severity}`,
    `- **Status:** ${pm.status.toUpperCase()}`,
    `- **Author:** ${pm.author}`,
    `- **Triggered:** ${pm.metrics?.triggeredAt || 'N/A'}`,
    `- **MTTA / MTTR:** ${pm.metrics?.mttaSeconds ?? 'N/A'}s / ${pm.metrics?.mttrSeconds ?? 'N/A'}s`,
    `- **Correlated Alerts:** ${pm.metrics?.alertCount ?? 1}`,
    '',
    '## Executive Summary',
    pm.summary,
    '',
    '## Customer & System Impact',
    pm.impact,
    '',
    '## Blameless Root Cause Analysis',
    pm.rootCause,
    '',
    '## Contributing Factors',
    ...(pm.contributingFactors || []).map((x) => `- ${x}`),
    '',
    '## What Went Well',
    ...(pm.whatWentWell || []).map((x) => `- ${x}`),
    '',
    '## What Went Wrong',
    ...(pm.whatWentWrong || []).map((x) => `- ${x}`),
    '',
    '## Lessons Learned',
    ...(pm.lessonsLearned || []).map((x) => `- ${x}`),
    '',
    '## Action Items',
    '| Status | Priority | Task | Owner | Due Date |',
    '|---|---|---|---|---|',
    ...(pm.actionItems || []).map((a) => `| ${a.status} | ${a.priority} | ${a.title} | ${ownerName(a.ownerId)} | ${a.dueDate || '-'} |`),
    '',
    '## Incident Timeline',
    ...(pm.timelineSnapshot || []).map((t) => `- **${t.timestamp}** [${t.type}] (${t.actor}): ${t.message}`),
    ''
  ];
  return lines.join('\n');
}

export function exportPostmortemHtml(pm, respondersMap = null) {
  const ownerName = (id) => (id && respondersMap?.get(id)?.name) || id || 'Unassigned';
  const renderList = (arr) =>
    `<ul>${(arr || []).map((item) => `<li>${escapeHtml(item)}</li>`).join('')}</ul>`;

  const actionRows = (pm.actionItems || [])
    .map(
      (a) =>
        `<tr><td>${escapeHtml(a.status.toUpperCase())}</td><td>${escapeHtml(a.priority)}</td><td>${escapeHtml(a.title)}</td><td>${escapeHtml(ownerName(a.ownerId))}</td><td>${escapeHtml(a.dueDate || '-')}</td></tr>`
    )
    .join('');

  const timelineRows = (pm.timelineSnapshot || [])
    .map(
      (t) =>
        `<tr><td class="mono">${escapeHtml(t.timestamp)}</td><td>${escapeHtml(t.type)}</td><td>${escapeHtml(t.actor)}</td><td>${escapeHtml(t.message)}</td></tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>${escapeHtml(pm.title)}</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #0f172a; line-height: 1.5; max-width: 820px; margin: 0 auto; padding: 24px; }
  header { border-bottom: 2px solid #0f172a; padding-bottom: 12px; margin-bottom: 20px; }
  h1 { font-size: 22px; margin: 0 0 8px 0; }
  h2 { font-size: 15px; text-transform: uppercase; letter-spacing: 0.04em; color: #1e293b; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; margin-top: 22px; }
  .meta { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px; font-size: 12px; }
  .meta strong { display: block; color: #475569; font-size: 10px; text-transform: uppercase; }
  table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 12px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
  th { background: #f1f5f9; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-weight: 700; font-size: 11px; background: #0f172a; color: #fff; }
  footer { margin-top: 28px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 8px; }
</style>
</head>
<body>
  <header>
    <span class="badge">${escapeHtml(pm.severity)}</span>
    <span class="badge">${escapeHtml(pm.status.toUpperCase())}</span>
    <h1>${escapeHtml(pm.title)}</h1>
  </header>
  <section class="meta">
    <div><strong>Incident Key</strong>${escapeHtml(pm.incidentKey)}</div>
    <div><strong>Service</strong>${escapeHtml(pm.serviceName)}</div>
    <div><strong>MTTA / MTTR</strong>${escapeHtml(`${pm.metrics?.mttaSeconds ?? 'N/A'}s / ${pm.metrics?.mttrSeconds ?? 'N/A'}s`)}</div>
    <div><strong>Correlated Alerts</strong>${escapeHtml(String(pm.metrics?.alertCount ?? 1))}</div>
  </section>
  <h2>Executive Summary</h2>
  <p>${escapeHtml(pm.summary)}</p>
  <h2>Customer &amp; System Impact</h2>
  <p>${escapeHtml(pm.impact)}</p>
  <h2>Blameless Root Cause Analysis</h2>
  <p>${escapeHtml(pm.rootCause)}</p>
  <h2>Contributing Factors</h2>
  ${renderList(pm.contributingFactors)}
  <h2>What Went Well</h2>
  ${renderList(pm.whatWentWell)}
  <h2>What Went Wrong</h2>
  ${renderList(pm.whatWentWrong)}
  <h2>Lessons Learned</h2>
  ${renderList(pm.lessonsLearned)}
  <h2>Follow-Up Action Items</h2>
  <table>
    <thead><tr><th>Status</th><th>Priority</th><th>Action Item</th><th>Owner</th><th>Due Date</th></tr></thead>
    <tbody>${actionRows || '<tr><td colspan="5">No action items recorded</td></tr>'}</tbody>
  </table>
  <h2>Chronological Incident Timeline</h2>
  <table>
    <thead><tr><th>Timestamp</th><th>Event</th><th>Actor</th><th>Details</th></tr></thead>
    <tbody>${timelineRows || '<tr><td colspan="4">No timeline entries</td></tr>'}</tbody>
  </table>
  <footer>Generated by IncidentDock Blameless Postmortem Studio &bull; Print-ready A4 Report</footer>
</body>
</html>`;
}
