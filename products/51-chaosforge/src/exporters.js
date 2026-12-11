'use strict';

const { escapeHtml, csvSafeCell } = require('./security');
const { computeWorkspaceReadiness } = require('./radar-engine');

const UTF8_BOM = '\uFEFF';

function buildCsv(headers, rows) {
  const lines = [];
  lines.push(headers.map((h) => csvSafeCell(h)).join(','));
  for (const row of rows) {
    lines.push(row.map((cell) => csvSafeCell(cell)).join(','));
  }
  return `${UTF8_BOM}${lines.join('\r\n')}\r\n`;
}

function yamlScalar(value) {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  const str = String(value).replace(/\r\n/g, '\n');
  return JSON.stringify(str);
}

function resolveList(storeOrList, key) {
  if (Array.isArray(storeOrList)) return storeOrList;
  if (storeOrList && storeOrList.state && Array.isArray(storeOrList.state[key])) {
    return storeOrList.state[key];
  }
  return [];
}

function exportGameDaysCsv(storeOrGameDays) {
  const gameDays = resolveList(storeOrGameDays, 'gameDays');
  const headers = [
    'id',
    'referenceCode',
    'title',
    'serviceSlug',
    'tier',
    'environment',
    'faultType',
    'status',
    'effectiveBlastRadiusPct',
    'riskLevel',
    'impactedSlugs',
    'mttdSeconds',
    'mttrSeconds',
    'steadyStateRecovered',
    'rollbackVerified',
    'certificateType',
    'certificateId',
    'createdBy',
    'startedAt',
    'completedAt',
    'abortedAt',
    'abortReason',
  ];

  const rows = gameDays.map((gd) => {
    const blast = gd.blastRadius || {};
    const impacted = Array.isArray(blast.impactedSlugs) ? blast.impactedSlugs.join('; ') : '';
    const certType = gd.completionCertId
      ? 'CFGD1'
      : gd.abortCertId
        ? 'CFAB1'
        : '';
    const certId = gd.completionCertId || gd.abortCertId || '';
    return [
      gd.id || '',
      gd.referenceCode || '',
      gd.title || '',
      gd.serviceSlug || '',
      gd.tier || '',
      gd.environment || '',
      gd.faultType || '',
      gd.status || '',
      blast.effectiveBlastRadiusPct ?? '',
      blast.riskLevel || '',
      impacted,
      gd.mttdSeconds ?? '',
      gd.mttrSeconds ?? '',
      gd.steadyStateRecovered !== null && gd.steadyStateRecovered !== undefined
        ? String(gd.steadyStateRecovered)
        : '',
      gd.rollbackVerified !== null && gd.rollbackVerified !== undefined
        ? String(gd.rollbackVerified)
        : '',
      certType,
      certId,
      gd.createdBy || '',
      gd.startedAt || '',
      gd.completedAt || '',
      gd.abortedAt || '',
      gd.abortReason || '',
    ];
  });

  return buildCsv(headers, rows);
}

function exportServicesCsv(storeOrServices) {
  const services = resolveList(storeOrServices, 'services');
  const headers = [
    'id',
    'slug',
    'name',
    'tier',
    'environment',
    'ownerTeam',
    'ownerEmail',
    'rtoTargetMinutes',
    'rpoTargetMinutes',
    'criticalCustomersCount',
    'dependsOn',
    'lastVerifiedGameDayAt',
    'lastGameDayCertId',
    'createdAt',
  ];

  const rows = services.map((svc) => [
    svc.id || '',
    svc.slug || '',
    svc.name || '',
    svc.tier || '',
    svc.environment || '',
    svc.ownerTeam || '',
    svc.ownerEmail || '',
    svc.rtoTargetMinutes ?? '',
    svc.rpoTargetMinutes ?? '',
    svc.criticalCustomersCount ?? 0,
    Array.isArray(svc.dependsOn) ? svc.dependsOn.join('; ') : '',
    svc.lastVerifiedGameDayAt || '',
    svc.lastGameDayCertId || '',
    svc.createdAt || '',
  ]);

  return buildCsv(headers, rows);
}

function exportFindingsCsv(storeOrFindings) {
  const items = resolveList(storeOrFindings, 'actionItems');
  const headers = [
    'id',
    'title',
    'serviceSlug',
    'gameDayId',
    'severity',
    'status',
    'ownerEmail',
    'description',
    'createdBy',
    'createdAt',
    'resolvedAt',
    'resolvedBy',
    'remediationNotes',
  ];

  const rows = items.map((item) => [
    item.id || '',
    item.title || '',
    item.serviceSlug || '',
    item.gameDayId || '',
    item.severity || '',
    item.status || '',
    item.ownerEmail || '',
    item.description || '',
    item.createdBy || '',
    item.createdAt || '',
    item.resolvedAt || '',
    item.resolvedBy || '',
    item.remediationNotes || '',
  ]);

  return buildCsv(headers, rows);
}

function exportAuditCsv(storeOrAudit) {
  const entries = resolveList(storeOrAudit, 'auditLog');
  const headers = ['seq', 'timestamp', 'action', 'actor', 'prevHash', 'hash', 'details'];

  const rows = entries.map((entry, idx) => [
    entry.seq ?? idx + 1,
    entry.timestamp || '',
    entry.action || '',
    entry.actor || '',
    entry.prevHash || '',
    entry.hash || '',
    typeof entry.details === 'string' ? entry.details : JSON.stringify(entry.details || {}),
  ]);

  return buildCsv(headers, rows);
}

function renderRunbookYaml(gameDay = {}, service = null) {
  const svc = service || {};
  const guardrails = gameDay.guardrails || {};
  const faultParams = gameDay.faultParameters || {};
  const blast = gameDay.blastRadius || {};
  const doraControls =
    Array.isArray(gameDay.doraControls) && gameDay.doraControls.length > 0
      ? gameDay.doraControls
      : ['DORA-ART24', 'DORA-ART25', 'SOC2-A1.3'];

  const lines = [
    'apiVersion: chaosforge.io/v1',
    'kind: ResilienceGameDay',
    'metadata:',
    `  id: ${yamlScalar(gameDay.id || 'unassigned')}`,
    `  referenceCode: ${yamlScalar(gameDay.referenceCode || 'GD-UNASSIGNED')}`,
    `  title: ${yamlScalar(gameDay.title || 'Resilience GameDay')}`,
    `  status: ${yamlScalar(gameDay.status || 'scheduled')}`,
    `  planSha256: ${yamlScalar(gameDay.planSha256 || '')}`,
    `  createdBy: ${yamlScalar(gameDay.createdBy || 'system')}`,
    `  createdAt: ${yamlScalar(gameDay.createdAt || new Date().toISOString())}`,
    'target:',
    `  serviceSlug: ${yamlScalar(gameDay.serviceSlug || svc.slug || 'unknown')}`,
    `  serviceName: ${yamlScalar(svc.name || gameDay.serviceName || gameDay.serviceSlug || 'unknown')}`,
    `  tier: ${yamlScalar(svc.tier || gameDay.tier || 'tier-1')}`,
    `  environment: ${yamlScalar(svc.environment || gameDay.environment || 'production')}`,
    `  injectedPct: ${Number(gameDay.injectedPct ?? 25)}`,
    `  effectiveBlastRadiusPct: ${Number(blast.effectiveBlastRadiusPct ?? 0)}`,
    `  riskLevel: ${yamlScalar(blast.riskLevel || 'LOW')}`,
    '  dependsOn:',
  ];

  const deps = Array.isArray(svc.dependsOn) ? svc.dependsOn : [];
  if (deps.length === 0) {
    lines.push('    []');
  } else {
    for (const dep of deps) {
      lines.push(`    - ${yamlScalar(dep)}`);
    }
  }

  lines.push(
    'fault:',
    `  type: ${yamlScalar(gameDay.faultType || 'latency_injection')}`,
    `  injectedPct: ${Number(gameDay.injectedPct ?? 25)}`,
    '  parameters:'
  );

  const paramKeys = Object.keys(faultParams);
  if (paramKeys.length === 0) {
    lines.push('    mode: "controlled"');
  } else {
    for (const k of paramKeys) {
      lines.push(`    ${String(k).replace(/[^a-zA-Z0-9_-]/g, '_')}: ${yamlScalar(faultParams[k])}`);
    }
  }

  lines.push(
    'guardrails:',
    `  maxErrorRatePct: ${Number(guardrails.maxErrorRatePct ?? 2.0)}`,
    `  maxP99LatencyMs: ${Number(guardrails.maxP99LatencyMs ?? guardrails.maxLatencyP99Ms ?? 800)}`,
    `  minAvailabilityPct: ${Number(guardrails.minAvailabilityPct ?? 99.5)}`,
    `  maxDurationMinutes: ${Number(guardrails.maxDurationMinutes ?? 30)}`,
    'steadyStateHypothesis:',
    `  summary: ${yamlScalar(gameDay.steadyStateHypothesis || 'Service sustains SLO error rate, P99 latency, and availability during and after controlled fault injection.')}`,
    `  rtoTargetMinutes: ${Number(svc.rtoTargetMinutes ?? 15)}`,
    `  rpoTargetMinutes: ${Number(svc.rpoTargetMinutes ?? 5)}`,
    'rollbackRunbook:',
    `  procedure: ${yamlScalar(gameDay.rollbackRunbook || 'Halt fault injector, trigger ChaosForge Kill Switch if breached, verify steady-state recovery, and seal Ed25519 certificate.')}`,
    '  emergencyKillSwitchEndpoint: "/api/v1/kill-switch"',
    'doraControls:'
  );

  for (const ctrl of doraControls) {
    lines.push(`  - ${yamlScalar(ctrl)}`);
  }

  return `${lines.join('\n')}\n`;
}

function getBasePrintStyles() {
  return `
    @page { size: A4; margin: 14mm; }
    * { box-sizing: border-box; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      color: #0f172a;
      background: #ffffff;
      margin: 0;
      padding: 20px;
      font-size: 12px;
      line-height: 1.45;
    }
    .page { max-width: 820px; margin: 0 auto; }
    .header {
      border-bottom: 3px solid #0f172a;
      padding-bottom: 12px;
      margin-bottom: 16px;
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
    }
    .eyebrow {
      font-size: 10px;
      text-transform: uppercase;
      letter-spacing: 1.4px;
      color: #475569;
      font-weight: 700;
    }
    h1 { font-size: 19px; margin: 4px 0 4px; color: #0f172a; letter-spacing: -0.2px; }
    h2 {
      font-size: 13px;
      text-transform: uppercase;
      letter-spacing: 0.8px;
      color: #1e293b;
      border-bottom: 1px solid #cbd5e1;
      padding-bottom: 4px;
      margin: 18px 0 10px;
    }
    .meta { font-size: 11px; color: #475569; }
    .badge {
      display: inline-block;
      padding: 3px 8px;
      border-radius: 4px;
      font-weight: 700;
      font-size: 10px;
      text-transform: uppercase;
      letter-spacing: 0.6px;
    }
    .badge-pass { background: #dcfce7; color: #166534; border: 1px solid #86efac; }
    .badge-abort { background: #fee2e2; color: #991b1b; border: 1px solid #fca5a5; }
    .badge-warn { background: #fef3c7; color: #92400e; border: 1px solid #fcd34d; }
    .badge-info { background: #e0f2fe; color: #075985; border: 1px solid #7dd3fc; }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 10px;
      margin: 12px 0 16px;
    }
    .kpi {
      border: 1px solid #cbd5e1;
      border-radius: 6px;
      padding: 10px;
      background: #f8fafc;
    }
    .kpi-label { font-size: 10px; text-transform: uppercase; color: #64748b; font-weight: 600; }
    .kpi-val { font-size: 16px; font-weight: 800; color: #0f172a; margin-top: 3px; }
    table { width: 100%; border-collapse: collapse; margin: 8px 0 14px; font-size: 11px; }
    th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; font-weight: 700; color: #1e293b; }
    .seal-box {
      border: 2px solid #0f172a;
      background: #f8fafc;
      border-radius: 6px;
      padding: 12px 14px;
      margin-top: 16px;
      page-break-inside: avoid;
    }
    .seal-title { font-size: 12px; font-weight: 800; letter-spacing: 0.6px; color: #0f172a; margin-bottom: 6px; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 10.5px; word-break: break-all; }
    .footer {
      margin-top: 20px;
      padding-top: 8px;
      border-top: 1px solid #cbd5e1;
      font-size: 10px;
      color: #64748b;
      display: flex;
      justify-content: space-between;
    }
  `;
}

function renderGameDayReportA4Html(store, gameDay) {
  const state = (store && store.state) || {};
  const workspaceName = (state.workspace && state.workspace.name) || 'ChaosForge Workspace';
  const service = Array.isArray(state.services)
    ? state.services.find((s) => s.slug === gameDay.serviceSlug) || {}
    : {};
  const telemetry = Array.isArray(gameDay.telemetrySamples) ? gameDay.telemetrySamples : [];
  const guardrails = gameDay.guardrails || {};
  const blast = gameDay.blastRadius || {};
  const blastPct = blast.effectiveBlastRadiusPct ?? 0;
  const riskLevel = blast.riskLevel || 'LOW';
  const impacted = Array.isArray(blast.impactedSlugs)
    ? blast.impactedSlugs
    : [gameDay.serviceSlug].filter(Boolean);

  const mttd = gameDay.mttdSeconds !== null && gameDay.mttdSeconds !== undefined ? `${gameDay.mttdSeconds}s` : 'N/A';
  const mttr = gameDay.mttrSeconds !== null && gameDay.mttrSeconds !== undefined ? `${gameDay.mttrSeconds}s` : 'N/A';
  const rtoTarget = service.rtoTargetMinutes !== undefined ? `${service.rtoTargetMinutes}m` : 'N/A';

  const statusUpper = String(gameDay.status || 'scheduled').toUpperCase();
  const isAborted = statusUpper === 'ABORTED';
  const badgeClass =
    statusUpper === 'COMPLETED' ? 'badge-pass' : isAborted ? 'badge-abort' : 'badge-info';

  const sealType = isAborted ? 'CFAB1' : 'CFGD1';
  const certId = isAborted
    ? gameDay.abortCertId || 'UNSEALED'
    : gameDay.completionCertId || 'UNSEALED';
  const tokenStr = isAborted
    ? gameDay.abortCertToken || ''
    : gameDay.completionCertToken || '';
  const certRecord = Array.isArray(state.certificates)
    ? state.certificates.find((c) => c.certId === certId)
    : null;
  const tokenExcerpt = tokenStr
    ? `${tokenStr.slice(0, 48)}...${tokenStr.slice(-24)}`
    : 'Pending Ed25519 seal — complete or abort GameDay to issue certificate';
  const sealedAt =
    (certRecord && certRecord.issuedAt) || gameDay.completedAt || gameDay.abortedAt || 'Pending';

  const maxErr = Number(guardrails.maxErrorRatePct ?? 2.0);
  const maxP99 = Number(guardrails.maxP99LatencyMs ?? 800);
  const minAvail = Number(guardrails.minAvailabilityPct ?? 99.5);

  const telemetryRows =
    telemetry.length === 0
      ? '<tr><td colspan="6">No steady-state telemetry samples recorded yet.</td></tr>'
      : telemetry
          .map((s) => {
            const p99 = s.p99LatencyMs ?? s.latencyP99Ms ?? 0;
            const errPct = s.errorRatePct ?? 0;
            const avail = s.availabilityPct ?? 100;
            const breached = errPct > maxErr || p99 > maxP99 || avail < minAvail;
            return `<tr>
            <td class="mono">${escapeHtml(s.timestamp || '')}</td>
            <td>${escapeHtml(s.phase || 'injection')}</td>
            <td>${escapeHtml(String(errPct))}%</td>
            <td>${escapeHtml(String(p99))} ms</td>
            <td>${escapeHtml(String(avail))}%</td>
            <td>${breached ? '<span class="badge badge-abort">BREACH</span>' : '<span class="badge badge-pass">OK</span>'}</td>
          </tr>`;
          })
          .join('\n');

  const generatedAt = new Date().toISOString();

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>${escapeHtml(`ChaosForge GameDay Report - ${gameDay.referenceCode || gameDay.id || ''}`)}</title>
  <style>${getBasePrintStyles()}</style>
</head>
<body>
  <div class="page">
    <div class="header">
      <div>
        <div class="eyebrow">${escapeHtml(workspaceName)} · DORA / SOC2 Audit Evidence</div>
        <h1>CHAOSFORGE RESILIENCE GAMEDAY EVIDENCE REPORT</h1>
        <div class="meta">
          Reference: <span class="mono">${escapeHtml(gameDay.referenceCode || '')}</span> ·
          ID: <span class="mono">${escapeHtml(gameDay.id || '')}</span> ·
          Title: <strong>${escapeHtml(gameDay.title || '')}</strong>
        </div>
      </div>
      <div style="text-align:right">
        <span class="badge ${badgeClass}">${escapeHtml(statusUpper)}</span>
        <div class="meta" style="margin-top:6px;">Generated: ${escapeHtml(generatedAt)}</div>
      </div>
    </div>

    <div class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">Target Service</div>
        <div class="kpi-val">${escapeHtml(gameDay.serviceSlug || '')}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Blast Radius</div>
        <div class="kpi-val">${escapeHtml(`${blastPct}% (${riskLevel})`)}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">MTTD / MTTR</div>
        <div class="kpi-val">${escapeHtml(`${mttd} / ${mttr}`)}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Service RTO Target</div>
        <div class="kpi-val">${escapeHtml(rtoTarget)}</div>
      </div>
    </div>

    <h2>1. Experiment Profile &amp; Blast Radius</h2>
    <table>
      <tbody>
        <tr>
          <th>Fault Type</th>
          <td>${escapeHtml(gameDay.faultType || '')} (${escapeHtml(String(gameDay.injectedPct ?? 25))}% injection)</td>
          <th>Tier / Environment</th>
          <td>${escapeHtml(gameDay.tier || service.tier || 'N/A')} / ${escapeHtml(gameDay.environment || service.environment || 'N/A')}</td>
        </tr>
        <tr>
          <th>Impacted Topology</th>
          <td>${escapeHtml(impacted.join(', ') || 'None')}</td>
          <th>Plan SHA-256</th>
          <td class="mono">${escapeHtml(gameDay.planSha256 || '')}</td>
        </tr>
        <tr>
          <th>Started At</th>
          <td class="mono">${escapeHtml(gameDay.startedAt || 'Not started')}</td>
          <th>Completed / Aborted At</th>
          <td class="mono">${escapeHtml(gameDay.completedAt || gameDay.abortedAt || 'In progress')}</td>
        </tr>
        <tr>
          <th>Safety Guardrails</th>
          <td colspan="3">
            Max Error Rate: ${escapeHtml(String(maxErr))}% ·
            Max P99 Latency: ${escapeHtml(String(maxP99))} ms ·
            Min Availability: ${escapeHtml(String(minAvail))}% ·
            Max Duration: ${escapeHtml(String(guardrails.maxDurationMinutes ?? 30))}m
          </td>
        </tr>
        <tr>
          <th>Steady-State Hypothesis</th>
          <td colspan="3">${escapeHtml(gameDay.steadyStateHypothesis || '')}</td>
        </tr>
        <tr>
          <th>Rollback Runbook</th>
          <td colspan="3">${escapeHtml(gameDay.rollbackRunbook || '')}</td>
        </tr>
        ${gameDay.abortReason ? `<tr><th>Abort Trigger / Reason</th><td colspan="3"><strong>${escapeHtml(gameDay.abortTrigger || '')}</strong>: ${escapeHtml(gameDay.abortReason)}</td></tr>` : ''}
        ${gameDay.summary ? `<tr><th>Post-Exercise Summary</th><td colspan="3">${escapeHtml(gameDay.summary)}</td></tr>` : ''}
      </tbody>
    </table>

    <h2>2. Steady-State Telemetry Timeline</h2>
    <table>
      <thead>
        <tr>
          <th>Timestamp</th>
          <th>Phase</th>
          <th>Error Rate</th>
          <th>Latency P99</th>
          <th>Availability</th>
          <th>Guardrail</th>
        </tr>
      </thead>
      <tbody>
        ${telemetryRows}
      </tbody>
    </table>

    <div class="seal-box">
      <div class="seal-title">ED25519 CRYPTOGRAPHIC RESILIENCE SEAL (${escapeHtml(sealType)})</div>
      <table>
        <tbody>
          <tr>
            <th style="width:26%;">Certificate ID</th>
            <td class="mono">${escapeHtml(certId)}</td>
          </tr>
          <tr>
            <th>Signing Key ID (kid)</th>
            <td class="mono">${escapeHtml((certRecord && certRecord.kid) || 'N/A')}</td>
          </tr>
          <tr>
            <th>Sealed At</th>
            <td class="mono">${escapeHtml(sealedAt)}</td>
          </tr>
          <tr>
            <th>Token Excerpt</th>
            <td class="mono">${escapeHtml(tokenExcerpt)}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="footer">
      <span>ChaosForge Cryptographic Resilience Engine</span>
      <span>DORA Art. 24–26 &amp; SOC 2 A1.2 / A1.3 Evidence Artifact</span>
    </div>
  </div>
</body>
</html>`;
}

function renderExecutiveResiliencePackA4Html(store) {
  const state = (store && store.state) || {};
  const workspace = state.workspace || {};
  const workspaceName = workspace.name || 'ChaosForge Workspace';
  const gameDays = Array.isArray(state.gameDays) ? state.gameDays : [];
  const readiness = computeWorkspaceReadiness(store);

  let auditStatus = 'VERIFIED';
  let auditCount = Array.isArray(state.auditLog) ? state.auditLog.length : 0;
  if (store && typeof store.verifyAuditChain === 'function') {
    const check = store.verifyAuditChain();
    auditStatus = check && check.valid ? 'VERIFIED' : 'TAMPERED';
    if (check && typeof check.total === 'number') auditCount = check.total;
  }

  const doraRows = readiness.doraControlsStatus
    .map((ctrl) => {
      const st = String(ctrl.status || 'partial').toUpperCase();
      const bClass =
        st === 'COMPLIANT' ? 'badge-pass' : st === 'NON_COMPLIANT' ? 'badge-abort' : 'badge-warn';
      return `<tr>
        <td><strong>${escapeHtml(ctrl.controlId)}</strong><br><span class="meta">${escapeHtml(ctrl.framework)}</span></td>
        <td>${escapeHtml(ctrl.title)}</td>
        <td><span class="badge ${bClass}">${escapeHtml(st)}</span></td>
        <td>${escapeHtml(ctrl.summary)}</td>
      </tr>`;
    })
    .join('\n');

  const serviceRows =
    readiness.services.length === 0
      ? '<tr><td colspan="6">No services registered.</td></tr>'
      : readiness.services
          .map((svc) => {
            const bClass = svc.compliant ? 'badge-pass' : 'badge-warn';
            return `<tr>
            <td><strong>${escapeHtml(svc.serviceSlug)}</strong><br><span class="meta">${escapeHtml(svc.name)}</span></td>
            <td>${escapeHtml(svc.tier)}</td>
            <td>${escapeHtml(svc.environment)}</td>
            <td>${escapeHtml(String(svc.cadenceDays))}d (${svc.daysSinceLastGameDay !== null ? `${escapeHtml(String(svc.daysSinceLastGameDay))}d ago` : 'Never'})</td>
            <td>${escapeHtml(String(svc.openCriticalFindingsCount))}</td>
            <td><span class="badge ${bClass}">${svc.compliant ? 'COMPLIANT' : 'ATTENTION'}</span></td>
          </tr>`;
          })
          .join('\n');

  const recentGameDays = gameDays.slice(-10).reverse();
  const gameDayRows =
    recentGameDays.length === 0
      ? '<tr><td colspan="6">No GameDays recorded.</td></tr>'
      : recentGameDays
          .map((gd) => {
            const st = String(gd.status || '').toUpperCase();
            const bClass =
              st === 'COMPLETED' ? 'badge-pass' : st === 'ABORTED' ? 'badge-abort' : 'badge-info';
            const certId = gd.completionCertId || gd.abortCertId || '—';
            return `<tr>
            <td class="mono">${escapeHtml(gd.referenceCode || gd.id || '')}</td>
            <td>${escapeHtml(gd.title || '')}</td>
            <td>${escapeHtml(gd.serviceSlug || '')}</td>
            <td>${escapeHtml(gd.faultType || '')}</td>
            <td><span class="badge ${bClass}">${escapeHtml(st)}</span></td>
            <td class="mono">${escapeHtml(certId)}</td>
          </tr>`;
          })
          .join('\n');

  const generatedAt = new Date().toISOString();

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>${escapeHtml(`Executive DORA / SOC2 Resilience Pack - ${workspaceName}`)}</title>
  <style>${getBasePrintStyles()}</style>
</head>
<body>
  <div class="page">
    <div class="header">
      <div>
        <div class="eyebrow">${escapeHtml(workspaceName)} · Board &amp; External Auditor Pack</div>
        <h1>EXECUTIVE DORA / SOC2 RESILIENCE &amp; GAMEDAY EVIDENCE PACK</h1>
        <div class="meta">
          Generated: ${escapeHtml(generatedAt)} ·
          Readiness Score: <strong>${escapeHtml(String(readiness.readinessScore))}/100 (Grade ${escapeHtml(readiness.grade)})</strong> ·
          Kill Switch: <strong>${readiness.globalKillSwitchActive ? 'ENGAGED' : 'STANDBY'}</strong>
        </div>
      </div>
      <div style="text-align:right">
        <span class="badge ${auditStatus === 'VERIFIED' ? 'badge-pass' : 'badge-abort'}">AUDIT CHAIN: ${escapeHtml(auditStatus)}</span>
        <div class="meta" style="margin-top:6px;">${escapeHtml(String(auditCount))} chained events</div>
      </div>
    </div>

    <div class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">Registered Services</div>
        <div class="kpi-val">${escapeHtml(String(readiness.metrics.totalServices))}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Completed GameDays</div>
        <div class="kpi-val">${escapeHtml(String(readiness.metrics.completedGameDaysCount))}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Open Crit/High Findings</div>
        <div class="kpi-val">${escapeHtml(String(readiness.metrics.openCriticalHighFindingsCount))}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Ed25519 Certificates</div>
        <div class="kpi-val">${escapeHtml(String(readiness.metrics.certificatesIssuedCount))}</div>
      </div>
    </div>

    <h2>1. DORA / SOC 2 / ISO 22301 Control Matrix</h2>
    <table>
      <thead>
        <tr>
          <th style="width:20%;">Control</th>
          <th style="width:28%;">Requirement</th>
          <th style="width:15%;">Status</th>
          <th>Evidence Summary</th>
        </tr>
      </thead>
      <tbody>
        ${doraRows}
      </tbody>
    </table>

    <h2>2. Service Topology &amp; Resilience Cadence</h2>
    <table>
      <thead>
        <tr>
          <th>Service</th>
          <th>Tier</th>
          <th>Env</th>
          <th>Cadence / Last Verified</th>
          <th>Open Crit/High</th>
          <th>Compliance</th>
        </tr>
      </thead>
      <tbody>
        ${serviceRows}
      </tbody>
    </table>

    <h2>3. Recent Resilience GameDays</h2>
    <table>
      <thead>
        <tr>
          <th>Ref</th>
          <th>Title</th>
          <th>Service</th>
          <th>Fault</th>
          <th>Status</th>
          <th>Ed25519 Seal ID</th>
        </tr>
      </thead>
      <tbody>
        ${gameDayRows}
      </tbody>
    </table>

    <div class="footer">
      <span>ChaosForge Cryptographic Resilience Platform</span>
      <span>Audit Chain Integrity: ${escapeHtml(auditStatus)}</span>
    </div>
  </div>
</body>
</html>`;
}

module.exports = {
  exportGameDaysCsv,
  exportServicesCsv,
  exportFindingsCsv,
  exportAuditCsv,
  renderRunbookYaml,
  renderGameDayReportA4Html,
  renderExecutiveResiliencePackA4Html,
};
